/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Run one frozen corpus entry through the landing proof's own
 * selector and price what it selected against the conservative reference. */

#include "dev_shadow_select.h"

#include "devloop.h"
#include "test_group_catalog.h"
#include "test_group_host_need.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "codeindex/codeindex.h"
#include "platform/positioned_file.h"
#include "sha3/sha3.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <errno.h>
#include <unistd.h>
#endif

#define SHADOW_PATCH_MAX (1024u * 1024u)
#define SHADOW_REVERSE_CAP 8192

static void shadow_eval_why(char *why, size_t why_len, const char *fmt, ...)
{
    if (!why || why_len == 0) return;
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(why, why_len, fmt, ap);
    va_end(ap);
}

/* ── one bit per catalog group ────────────────────────────────────────── */
struct shadow_marks {
    size_t n;
    bool *reference;
    bool *selected;
    bool *floor;
    bool *edge;
    bool *explained;   /* reached by an include-explained selection */
    bool *name_only;   /* reached by an unexplained caller hop */
    bool *predicted;   /* the rule-enabled fresh set */
    bool *umbrella;    /* the ZCL_SHADOW_FLOOR_FAMILY expansion */
};

static void shadow_marks_free(struct shadow_marks *m)
{
    free(m->reference);
    free(m->selected);
    free(m->floor);
    free(m->edge);
    free(m->explained);
    free(m->name_only);
    free(m->predicted);
    free(m->umbrella);
}

static bool shadow_marks_init(struct shadow_marks *m)
{
    memset(m, 0, sizeof(*m));
    m->n = zcl_test_group_catalog_count();
    m->reference = zcl_calloc(m->n, sizeof(bool), "shadow_ref");
    m->selected = zcl_calloc(m->n, sizeof(bool), "shadow_sel");
    m->floor = zcl_calloc(m->n, sizeof(bool), "shadow_floor");
    m->edge = zcl_calloc(m->n, sizeof(bool), "shadow_edge");
    m->explained = zcl_calloc(m->n, sizeof(bool), "shadow_expl");
    m->name_only = zcl_calloc(m->n, sizeof(bool), "shadow_name_only");
    m->predicted = zcl_calloc(m->n, sizeof(bool), "shadow_pred");
    m->umbrella = zcl_calloc(m->n, sizeof(bool), "shadow_umbrella");
    return m->n > 0 && m->reference && m->selected && m->floor && m->edge &&
           m->explained && m->name_only && m->predicted && m->umbrella;
}

static size_t shadow_catalog_index(const char *full)
{
    size_t n = zcl_test_group_catalog_count();
    for (size_t i = 0; i < n; i++)
        if (strcmp(zcl_test_group_catalog_at(i), full) == 0) return i;
    return SIZE_MAX;
}

struct shadow_mark_sink {
    bool *bits;
};

static bool shadow_mark_visit(const char *full, void *ctx)
{
    struct shadow_mark_sink *sink = ctx;
    size_t i = shadow_catalog_index(full);
    if (i == SIZE_MAX) return false;
    sink->bits[i] = true;
    return true;
}

static bool shadow_mark_tokens(const char (*groups)[ZCL_DEVLOOP_GROUP_MAX],
                               size_t len, bool *bits)
{
    struct shadow_mark_sink sink = {bits};
    for (size_t i = 0; i < len; i++)
        if (!zcl_test_group_family_expand(groups[i], shadow_mark_visit, &sink))
            return false;
    return true;
}

/* The landing reference: the universal selector's catalog, minus exactly the
 * groups whose declared host need this tree cannot meet. */
static bool shadow_mark_reference(const char *root, struct shadow_marks *m)
{
    for (size_t i = 0; i < m->n; i++) {
        struct zcl_test_group_host_need need;
        if (!zcl_test_group_host_need(zcl_test_group_catalog_at(i), &need))
            return false;
        m->reference[i] = zcl_test_group_host_need_selectable(root, &need);
    }
    return true;
}

/* Cross-component edges: graph-dimension selections reached through a file
 * outside the changed component. */
static bool shadow_mark_edges(const struct zcl_devloop_plan *plan,
                              const char *component, struct shadow_marks *m)
{
    for (size_t i = 0; i < plan->selections_len; i++) {
        const struct zcl_devloop_selection *s = &plan->selections[i];
        if (s->dim == ZCL_DEVLOOP_DIM_OPAQUE) continue;
        const char *via = zcl_devloop_selection_via(plan, s);
        const char *group = zcl_devloop_selection_group(plan, s);
        if (!via || !group) return false;
        char via_component[ZCL_SHADOW_PATH_MAX];
        zcl_shadow_component_of(via, via_component, sizeof(via_component));
        if (strcmp(via_component, component) == 0) continue;
        struct shadow_mark_sink sink = {m->edge};
        if (!zcl_test_group_family_expand(group, shadow_mark_visit, &sink))
            return false;
    }
    return true;
}

/* Which selected groups the include graph explains and which only a bare
 * caller-name match reached (the codeindex_callers() name-only lookup). */
static bool shadow_mark_explained(const char *root,
                                  const struct zcl_shadow_entry *e,
                                  const struct zcl_devloop_plan *plan,
                                  struct shadow_marks *m,
                                  struct zcl_shadow_proof_graph *g)
{
    bool *explained = zcl_calloc(plan->selections_len + 1, sizeof(bool),
                                 "shadow_explained");
    if (!explained) return false;
    bool ok = zcl_shadow_explained_selections(root, e, plan, explained,
                                              &g->caller_hops,
                                              &g->collision_hops);
    for (size_t i = 0; ok && i < plan->selections_len; i++) {
        struct shadow_mark_sink sink = {explained[i] ? m->explained
                                                     : m->name_only};
        const char *group = zcl_devloop_selection_group(plan, &plan->selections[i]);
        ok = group && zcl_test_group_family_expand(group,
                                          shadow_mark_visit, &sink);
    }
    free(explained);
    return ok;
}

/* ── patch bytes ──────────────────────────────────────────────────────── */

/* Read exactly the pinned size, tolerating short reads but never an early
 * EOF. The positioned file retains sole ownership of the descriptor. */
static bool shadow_read_patch(const struct platform_positioned_file *file,
                              uint8_t *bytes, size_t len)
{
    size_t off = 0;
    while (off < len) {
#ifdef _WIN32
        int64_t n = platform_positioned_file_read(file, bytes + off,
                                                  len - off, off);
#else
        int fd = (int)platform_positioned_file_native_fd(file);
        ssize_t n = pread(fd, bytes + off, len - off, (off_t)off);
        if (n < 0 && errno == EINTR) continue;
#endif
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

static bool shadow_load_patch(const struct zcl_shadow_eval_ctx *ctx,
                              const struct zcl_shadow_entry *e,
                              uint8_t **bytes, size_t *len)
{
    char name[ZCL_SHADOW_ID_MAX + sizeof(".patch")];
    int n = snprintf(name, sizeof(name), "%s.patch", e->id);
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    if (n <= 0 || (size_t)n >= sizeof(name) ||
        !platform_positioned_file_open_beneath(&file, ctx->fixture_dir, name))
        return false;
    struct platform_positioned_file_snapshot before, after;
    bool ok = platform_positioned_file_snapshot(&file, &before) &&
              before.size > 0 && before.size < SHADOW_PATCH_MAX;
    if (ok) {
        *len = (size_t)before.size;
        *bytes = zcl_malloc(*len, "shadow_patch");
        ok = *bytes && shadow_read_patch(&file, *bytes, *len) &&
             platform_positioned_file_snapshot(&file, &after) &&
             platform_positioned_file_snapshot_equal(&before, &after);
    }
    platform_positioned_file_close(&file);
    return ok;
}

static bool shadow_same_file_set(const struct zcl_shadow_entry *e,
                                 const struct zcl_shadow_patch_facts *p)
{
    if (e->file_count != p->file_count) return false;
    for (size_t i = 0; i < e->file_count; i++) {
        bool found = false;
        for (size_t j = 0; j < p->file_count; j++)
            found = found || strcmp(e->files[i], p->files[j]) == 0;
        if (!found) return false;
    }
    return true;
}

/* ── build actions ────────────────────────────────────────────────────── */

bool zcl_shadow_tu_add(struct zcl_shadow_tu_set *s, const char *path)
{
    for (size_t i = 0; i < s->len; i++)
        if (strcmp(s->paths[i], path) == 0) return true;
    if (s->len >= s->cap) return false;
    int n = snprintf(s->paths[s->len], sizeof(*s->paths), "%s", path);
    if (n < 0 || (size_t)n >= sizeof(*s->paths)) return false;
    s->len++;
    return true;
}

/* Every TU whose depfile names `file`. A reader other than the file itself
 * of a NON-contract file is a private premise: that TU depends on bytes the
 * contract root does not cover. */
static bool shadow_tu_add_reverse(struct codeindex *ci, const char *component,
                                  const char *file, struct zcl_shadow_tu_set *set,
                                  char (*tmp)[256], bool *known,
                                  uint32_t *private_readers)
{
    enum codeindex_include_dim dim = CODEINDEX_INCLUDE_DIM_UNAVAILABLE;
    int n = codeindex_reverse_includes(ci, file, tmp, SHADOW_REVERSE_CAP,
                                       &dim);
    if (n < 0) return false;
    *known = *known && dim == CODEINDEX_INCLUDE_DIM_COMPLETE;
    bool contract = zcl_shadow_path_is_contract(component, file);
    for (int i = 0; i < n; i++) {
        if (!zcl_shadow_tu_add(set, tmp[i])) return false;
        if (!contract && strcmp(tmp[i], file) != 0) (*private_readers)++;
    }
    return true;
}

/* How many translation units must recompile: the changed TUs themselves plus
 * every TU whose depfile names a changed file; every TU for a build-graph
 * edit. `known` is false when the include graph could not answer. */
static bool shadow_count_build(const char *root,
                               const struct zcl_shadow_entry *e,
                               struct zcl_shadow_result *out)
{
    size_t total = 0;
    int64_t newest = 0;
    out->build_known = false;
    if (!codeindex_depfile_graph(root, &total, &newest) ||
        !total || total > UINT32_MAX) return true;
    out->build_total = (uint32_t)total;
    out->build_invalidated = out->build_total;
    for (size_t i = 0; i < e->file_count; i++)
        if (zcl_shadow_path_is_build_graph(e->files[i])) {
            out->build_known = true;
            return true;
        }
    struct codeindex *ci = codeindex_open_existing(root);
    if (!ci) return true;
    struct zcl_shadow_tu_set set = {0};
    set.cap = SHADOW_REVERSE_CAP + ZCL_SHADOW_MAX_FILES;
    set.paths = zcl_calloc(set.cap, sizeof(*set.paths), "shadow_tus");
    char (*tmp)[256] = zcl_calloc(SHADOW_REVERSE_CAP, sizeof(*tmp),
                                  "shadow_rev");
    bool known = true, ok = set.paths && tmp;
    for (size_t i = 0; ok && i < e->file_count; i++) {
        if (codeindex_path_is_translation_unit(e->files[i]))
            ok = zcl_shadow_tu_add(&set, e->files[i]);
        ok = ok && shadow_tu_add_reverse(ci, e->component, e->files[i], &set,
                                         tmp, &known, &out->private_readers);
    }
    out->build_known = ok && known && set.len <= total;
    out->build_invalidated = out->build_known ? (uint32_t)set.len
                                              : out->build_total;
    free(set.paths);
    free(tmp);
    codeindex_close(ci);
    return ok;
}

/* ── premises ─────────────────────────────────────────────────────────── */

static bool shadow_is_source(const char *path)
{
    size_t n = strlen(path);
    return (n > 2 && (strcmp(path + n - 2, ".c") == 0 ||
                      strcmp(path + n - 2, ".h") == 0)) ||
           (n > 4 && strcmp(path + n - 4, ".def") == 0);
}

static bool shadow_is_harness(const char *path)
{
    if (strncmp(path, "tests/harness/", 14) != 0) return false;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return strncmp(base, "test_", 5) != 0 ||
           strcmp(base, "test_parallel.c") == 0;
}

static uint32_t shadow_file_fields(const struct zcl_shadow_patch_facts *p,
                                   size_t i)
{
    const char *path = p->files[i];
    uint32_t bits = 0;
    size_t n = strlen(path);
    if (shadow_is_source(path)) bits |= 1u << ZCL_SHADOW_FIELD_SOURCE_CLOSURE;
    if (p->created[i] && n > 2 && strcmp(path + n - 2, ".h") == 0)
        bits |= 1u << ZCL_SHADOW_FIELD_NEGATIVE_LOOKUPS;
    if (zcl_shadow_path_is_generator_input(path))
        bits |= 1u << ZCL_SHADOW_FIELD_GENERATED_INPUTS;
    if (zcl_shadow_path_is_build_graph(path))
        bits |= (1u << ZCL_SHADOW_FIELD_FLAGS) |
                (1u << ZCL_SHADOW_FIELD_BUILD_GRAPH);
    if (shadow_is_harness(path)) bits |= 1u << ZCL_SHADOW_FIELD_HARNESS;
    if (strstr(path, "/fixtures/")) bits |= 1u << ZCL_SHADOW_FIELD_FIXTURES;
    return bits;
}

static uint32_t shadow_premise_fields(const struct zcl_shadow_patch_facts *p,
                                      const struct zcl_devloop_plan *plan)
{
    uint32_t bits = 0;
    bool impl = false;
    for (size_t i = 0; i < p->file_count; i++) {
        bits |= shadow_file_fields(p, i);
        size_t n = strlen(p->files[i]);
        impl = impl || (n > 2 && strcmp(p->files[i] + n - 2, ".c") == 0);
    }
    if (impl && (plan->closure_groups_len > 0 || plan->closure_universal))
        bits |= 1u << ZCL_SHADOW_FIELD_DEPENDENCY_CLOSURE;
    if (p->contract_change != ZCL_SHADOW_CONTRACT_NONE)
        bits |= 1u << ZCL_SHADOW_FIELD_INTEGRATION_EDGES;
    if (p->contract_change == ZCL_SHADOW_CONTRACT_MOVED)
        bits |= (1u << ZCL_SHADOW_FIELD_INVARIANTS) |
                (1u << ZCL_SHADOW_FIELD_ABI_GENERATION);
    return bits;
}

static bool shadow_global_premise(uint32_t fields)
{
    return (fields & ((1u << ZCL_SHADOW_FIELD_FLAGS) |
                      (1u << ZCL_SHADOW_FIELD_NEGATIVE_LOOKUPS) |
                      (1u << ZCL_SHADOW_FIELD_HARNESS) |
                      (1u << ZCL_SHADOW_FIELD_GENERATED_INPUTS))) != 0;
}

/* ── pricing ──────────────────────────────────────────────────────────── */

struct shadow_pricing {
    const struct zcl_shadow_weights *w;
    uint32_t median_group;
    const struct zcl_shadow_lint_premises *premises; /* NULL: full lint */
    struct zcl_shadow_tally *tally;                  /* NULL: no tally */
};

static uint64_t shadow_group_ms(const struct shadow_pricing *p,
                                const char *full, uint32_t *unweighted)
{
    uint32_t ms = 0;
    if (zcl_shadow_weight_ms(p->w, ZCL_SHADOW_OBLIGATION_TEST_GROUP, full,
                             &ms))
        return ms;
    (*unweighted)++;
    return p->median_group;
}

static uint64_t shadow_lint_ms(const struct shadow_pricing *p, uint32_t *count)
{
    uint64_t sum = 0;
    *count = 0;
    for (size_t i = 0; i < p->w->count; i++)
        if (p->w->rows[i].kind == ZCL_SHADOW_OBLIGATION_LINT_GATE) {
            sum += p->w->rows[i].mean_ms;
            (*count)++;
        }
    return sum;
}

static enum zcl_shadow_layer shadow_layer_of(const struct shadow_marks *m,
                                             size_t i)
{
    if (m->floor[i]) return ZCL_SHADOW_LAYER_CONTRACT;
    return m->edge[i] ? ZCL_SHADOW_LAYER_INTEGRATION : ZCL_SHADOW_LAYER_CALLER;
}

static void shadow_price_selected(const struct shadow_pricing *p,
                                  const struct shadow_marks *m, size_t i,
                                  struct zcl_shadow_result *out)
{
    uint64_t ms = shadow_group_ms(p, zcl_test_group_catalog_at(i),
                                  &out->unweighted);
    enum zcl_shadow_layer layer = shadow_layer_of(m, i);
    out->groups_selected++;
    out->fresh_cost_ms += ms;
    out->graph.nodes[layer]++;
    out->graph.ms[layer] += ms;
    if (!m->floor[i] && !m->explained[i] && m->name_only[i]) {
        out->graph.collision_groups++;
        out->graph.collision_ms += ms;
    }
}

static void shadow_price(const struct shadow_pricing *p,
                         const struct shadow_marks *m,
                         struct zcl_shadow_result *out)
{
    uint32_t lint_count = 0, ignored = 0;
    uint64_t lint = shadow_lint_ms(p, &lint_count);
    out->lint_selected = out->lint_reference = lint_count;
    out->lint_cost_ms = lint;
    out->fresh_cost_ms = out->reference_cost_ms = lint;
    for (size_t i = 0; i < m->n; i++) {
        if (m->selected[i]) shadow_price_selected(p, m, i, out);
        if (m->reference[i]) {
            out->groups_reference++;
            out->reference_cost_ms +=
                shadow_group_ms(p, zcl_test_group_catalog_at(i), &ignored);
        }
        out->floor_groups += m->floor[i] ? 1u : 0u;
        out->edges_selected += (m->edge[i] && m->selected[i]) ? 1u : 0u;
        out->edges_reference += (m->reference[i] && !m->floor[i]) ? 1u : 0u;
    }
}

/* Comma-separated catalog names of `bits`; "..." marks a list that did not
 * fit, which zcl_shadow_render_prediction() refuses to record. */
static void shadow_names_of(const struct shadow_marks *m, const bool *bits,
                            char *out, size_t cap)
{
    size_t pos = 0;
    out[0] = '\0';
    for (size_t i = 0; i < m->n; i++) {
        if (!bits[i]) continue;
        int n = snprintf(out + pos, cap - pos, "%s%s", pos ? "," : "",
                         zcl_test_group_catalog_at(i));
        if (n <= 0 || (size_t)n >= cap - pos) {
            (void)snprintf(out + (pos > cap - 4 ? cap - 4 : pos), 4, "...");
            return;
        }
        pos += (size_t)n;
    }
}

static uint32_t shadow_lint_max(const struct shadow_pricing *p)
{
    uint32_t max = 0;
    for (size_t i = 0; i < p->w->count; i++)
        if (p->w->rows[i].kind == ZCL_SHADOW_OBLIGATION_LINT_GATE &&
            p->w->rows[i].mean_ms > max)
            max = p->w->rows[i].mean_ms;
    return max;
}

static void shadow_lint_gate(const struct shadow_pricing *p, size_t row,
                             const char *id, struct zcl_shadow_result *out)
{
    const struct zcl_shadow_weight *w = &p->w->rows[row];
    const struct zcl_shadow_lint_premise *premise =
        zcl_shadow_lint_premise_find(p->premises, id, w->name);
    bool priced = false;
    uint64_t ms = zcl_shadow_lint_gate_ms(premise, w->mean_ms, &priced);
    out->lint_premise_ms += ms;
    if (priced) {
        out->lint_premise_gates++;
        out->lint_units_total += premise->units;
        out->lint_units_fresh += premise->fresh;
    }
    if (p->tally) {
        p->tally->lint_ms[row] += w->mean_ms;
        p->tally->lint_premise_ms[row] += ms;
        p->tally->lint_entries[row]++;
    }
}

/* Every lint gate stays in the prediction. A gate whose premise rows let
 * units inherit is priced as its select run plus its fresh units; every
 * other gate, and every gate of an entry with no rows, at full weight. */
static void shadow_price_lint_premise(const struct shadow_pricing *p,
                                      struct zcl_shadow_result *out)
{
    out->class_n[ZCL_SHADOW_CLASS_LINT] = out->lint_selected;
    out->class_ms[ZCL_SHADOW_CLASS_LINT] = out->lint_cost_ms;
    out->lint_premise_ms = 0;
    for (size_t i = 0; i < p->w->count; i++)
        if (p->w->rows[i].kind == ZCL_SHADOW_OBLIGATION_LINT_GATE)
            shadow_lint_gate(p, i, out->id, out);
    out->premise_rule_cost_ms =
        out->rule_cost_ms - out->lint_cost_ms + out->lint_premise_ms;
}

static void shadow_rule_block(bool all, struct zcl_shadow_result *out)
{
    const char *why = "";
    if (all)
        why = "fallback";
    else if (out->patch.contract_change == ZCL_SHADOW_CONTRACT_MOVED)
        why = "contract_moved";
    else if (out->patch.contract_change == ZCL_SHADOW_CONTRACT_ADDITIVE)
        why = "contract_additive";
    else if (out->private_readers > 0)
        why = "private_reader";
    else if (!out->build_known)
        why = "build_graph_unknown";
    (void)snprintf(out->rule_block, sizeof(out->rule_block), "%s", why);
}

/* A carried obligation's standing today: it reads no changed source and the
 * rule (or the absence of any dependency) admits it, but the only verdicts
 * this host holds were written by its own uid, under a key that folds the
 * whole source tree into one root. */
static enum zcl_shadow_eligibility
shadow_carried_eligibility(const struct zcl_shadow_result *out)
{
    struct zcl_shadow_eligibility_claim claim = {
        .sensitivity = ZCL_SHADOW_SENSITIVITY_IMAGE,
        .source_changed = false,
        .rule = ZCL_SHADOW_REUSE_ADMIT,
        .missing_key_fields = out->key_gap_fields,
        .inputs_match = out->key_gap_fields == 0,
        .source = ZCL_SHADOW_SOURCE_LOCAL_SAME_UID,
    };
    return zcl_shadow_reuse_eligible(&claim);
}

static void shadow_carry(const struct shadow_pricing *p, size_t i,
                         enum zcl_shadow_eligibility why,
                         struct zcl_shadow_result *out)
{
    uint32_t ignored = 0;
    out->carried_groups++;
    out->carried_by_reason[why]++;
    if (why != ZCL_SHADOW_ELIGIBLE) return;
    out->eligible_groups++;
    out->eligible_cost_ms -=
        shadow_group_ms(p, zcl_test_group_catalog_at(i), &ignored);
}

static enum zcl_shadow_class shadow_class_of(const struct shadow_marks *m,
                                             size_t i, bool all)
{
    if (all) return ZCL_SHADOW_CLASS_FALLBACK;
    if (m->umbrella[i]) return ZCL_SHADOW_CLASS_FLOOR;
    switch (shadow_layer_of(m, i)) {
    case ZCL_SHADOW_LAYER_CONTRACT: return ZCL_SHADOW_CLASS_DIRECT;
    case ZCL_SHADOW_LAYER_CALLER: return ZCL_SHADOW_CLASS_CALLER;
    case ZCL_SHADOW_LAYER_INTEGRATION:
    case ZCL_SHADOW_LAYER__COUNT: break;
    }
    return ZCL_SHADOW_CLASS_INTEGRATION;
}

static void shadow_keep(const struct shadow_pricing *p,
                        const struct shadow_marks *m, size_t i, bool all,
                        struct zcl_shadow_result *out)
{
    uint32_t ignored = 0;
    uint64_t ms = shadow_group_ms(p, zcl_test_group_catalog_at(i), &ignored);
    enum zcl_shadow_class c = shadow_class_of(m, i, all);
    out->predicted_groups++;
    out->rule_cost_ms += ms;
    out->class_n[c]++;
    out->class_ms[c] += ms;
    if (p->tally && i < p->tally->groups) {
        p->tally->group_ms[i] += ms;
        p->tally->group_entries[i]++;
    }
    if (ms > out->critical_rule_ms) out->critical_rule_ms = (uint32_t)ms;
    if (m->selected[i]) out->graph.predicted[shadow_layer_of(m, i)]++;
}

static void shadow_layer_names(struct shadow_marks *m,
                               struct zcl_shadow_result *out)
{
    /* Collision accounting is finished. Reuse its scratch bitset. */
    bool *bits = m->name_only;
    for (unsigned layer = 0; layer < ZCL_SHADOW_LAYER__COUNT; layer++) {
        for (size_t i = 0; i < m->n; i++)
            bits[i] = m->predicted[i] && m->selected[i] &&
                      shadow_layer_of(m, i) == (enum zcl_shadow_layer)layer;
        shadow_names_of(m, bits, out->fresh_layer_names[layer],
                        sizeof(out->fresh_layer_names[layer]));
    }
}

static void shadow_predict_one(const struct shadow_pricing *p,
                               struct shadow_marks *m, size_t i, bool all,
                               bool rule_ok,
                               enum zcl_shadow_eligibility carried,
                               struct zcl_shadow_result *out)
{
    bool keep = all ? m->reference[i]
                    : m->selected[i] && (!rule_ok || m->floor[i]);
    if (!all && m->selected[i] && !keep) out->rule_reusable++;
    if (keep) {
        m->predicted[i] = true;
        shadow_keep(p, m, i, all, out);
    } else if (m->reference[i]) {
        shadow_carry(p, i, carried, out);
    }
}

/* The reuse-enabled selector's prediction, fixed before any proof runs:
 *  - a fallback reason, or a selector that could not enumerate, runs the
 *    reference (ALL);
 *  - otherwise, when the compositional rule holds (contract root unchanged,
 *    no private reader, build graph known), only the contract layer runs
 *    fresh and callers and integration edges are carried;
 *  - otherwise every selected group runs.
 * Lint gates are source-sensitive and always run. rule_cost_ms is this
 * prediction's bill; eligible_cost_ms is the bill when only reuse that is
 * receivable today is taken. */
static void shadow_predict(const struct shadow_pricing *p,
                           struct shadow_marks *m, bool rule_ok,
                           struct zcl_shadow_result *out)
{
    bool all = out->fallback != ZCL_SHADOW_FALLBACK_NONE ||
               out->selector_universal;
    uint32_t ignored = 0;
    enum zcl_shadow_eligibility carried = shadow_carried_eligibility(out);
    out->predict_mode = all ? ZCL_SHADOW_PREDICT_ALL : ZCL_SHADOW_PREDICT_EXACT;
    out->rule_cost_ms = out->lint_cost_ms;
    out->eligible_cost_ms = out->reference_cost_ms;
    out->critical_rule_ms = out->critical_reference_ms = shadow_lint_max(p);
    shadow_rule_block(all, out);
    for (size_t i = 0; i < m->n; i++) {
        uint64_t ms = m->reference[i] ? shadow_group_ms(
                          p, zcl_test_group_catalog_at(i), &ignored) : 0;
        if (ms > out->critical_reference_ms)
            out->critical_reference_ms = (uint32_t)ms;
        shadow_predict_one(p, m, i, all, rule_ok, carried, out);
    }
    if (!out->selector_universal)
        shadow_names_of(m, m->selected, out->selected_names,
                        sizeof(out->selected_names));
    if (!all) {
        shadow_names_of(m, m->predicted, out->predicted_names,
                        sizeof(out->predicted_names));
        shadow_layer_names(m, out);
    }
    shadow_price_lint_premise(p, out);
}

/* ── evaluation ───────────────────────────────────────────────────────── */

/* The batch ledger deduplicates by group. Check each path separately so
 * a sibling cannot mask an unknown input or steal a shared attribution. */
static bool shadow_mapped(const struct zcl_devloop_plan *plan)
{
    for (size_t i = 0; i < plan->path_groups_len; i++) {
        const char *group = plan->path_groups[i];
        if (strcmp(group, ZCL_SHADOW_FLOOR_FAMILY) &&
            strcmp(group, "test_" ZCL_SHADOW_FLOOR_FAMILY)) return true;
    }
    return false;
}

static const char *shadow_refusal(const struct zcl_shadow_eval_ctx *ctx,
                                  const struct zcl_shadow_entry *e,
                                  struct zcl_devloop_plan *plan)
{
    const char *files[ZCL_SHADOW_MAX_FILES];
    for (size_t i = 0; i < e->file_count; i++) {
        files[i] = e->files[i];
        if (!zcl_devloop_plan_files(&files[i], 1, plan))
            return "plan_files_refused";
        if (!shadow_mapped(plan)) return "unmapped-input";
    }
    if (e->file_count > 1 && !zcl_devloop_plan_files(files, e->file_count, plan))
        return "plan_files_refused";
    if (!zcl_devloop_plan_add_closure(ctx->root, files, e->file_count, plan))
        return "closure-unavailable";
    const char *reason = NULL;
    if (zcl_devloop_plan_proof_admissible(plan, &reason)) return NULL;
    return reason ? reason : "plan-refused";
}

static bool shadow_select(const struct zcl_shadow_eval_ctx *ctx,
                          const struct zcl_shadow_entry *e,
                          const struct zcl_devloop_plan *plan, bool refused,
                          struct shadow_marks *m,
                          struct zcl_shadow_proof_graph *g)
{
    struct shadow_mark_sink umbrella = {m->umbrella};
    if (!shadow_mark_reference(ctx->root, m) ||
        !zcl_test_group_family_expand(ZCL_SHADOW_FLOOR_FAMILY,
                                      shadow_mark_visit, &umbrella))
        return false;
    if (refused || plan->closure_universal) {
        memcpy(m->selected, m->reference, m->n * sizeof(bool));
    } else if (!shadow_mark_tokens(plan->path_groups, plan->path_groups_len,
                                   m->selected) ||
               !shadow_mark_tokens(plan->closure_groups,
                                   plan->closure_groups_len, m->selected)) {
        return false;
    }
    if (refused || plan->closure_universal) return true;
    return shadow_mark_tokens(plan->path_groups, plan->path_groups_len,
                              m->floor) &&
           shadow_mark_edges(plan, e->component, m) &&
           shadow_mark_explained(ctx->root, e, plan, m, g);
}

static void shadow_scope(const struct zcl_shadow_entry *e,
                         const struct zcl_devloop_plan *plan, bool refused,
                         struct zcl_shadow_result *out)
{
    struct zcl_shadow_scope_facts f = {0};
    f.bytes_mismatch = !out->bytes_verified;
    f.plan_refused = refused || !out->build_known;
    f.consensus_policy = !refused && (plan->consensus_risk || plan->sealed_core);
    f.closure_universal = !refused && plan->closure_universal;
    for (size_t i = 0; i < e->file_count; i++) {
        f.build_graph_input = f.build_graph_input ||
                              zcl_shadow_path_is_build_graph(e->files[i]);
        f.generated_input = f.generated_input ||
                            zcl_shadow_path_is_generator_input(e->files[i]);
    }
    f.negative_lookup =
        (out->premise_fields & (1u << ZCL_SHADOW_FIELD_NEGATIVE_LOOKUPS)) != 0;
    f.contract_moved =
        out->patch.contract_change == ZCL_SHADOW_CONTRACT_MOVED;
    out->fallback = zcl_shadow_classify(&f);
    out->selector_universal = refused || plan->closure_universal;
}

static void shadow_premise_counts(struct zcl_shadow_result *out)
{
    if (shadow_global_premise(out->premise_fields) || out->selector_universal ||
        !out->build_known)
        out->premise_groups = out->groups_reference;
    else if (out->patch.contract_change != ZCL_SHADOW_CONTRACT_NONE ||
             out->private_readers > 0)
        out->premise_groups = out->groups_selected;
    else
        out->premise_groups = out->floor_groups;
    out->key_gap_fields =
        out->premise_fields & zcl_shadow_component_input_key_gaps();
    if (out->premise_fields & (1u << ZCL_SHADOW_FIELD_SOURCE_CLOSURE))
        out->key_gap_fields |= 1u << ZCL_SHADOW_FIELD_UNIT_ID;
}

static bool shadow_load_and_verify(const struct zcl_shadow_eval_ctx *ctx,
                                   const struct zcl_shadow_entry *e,
                                   struct zcl_shadow_result *out, char *why,
                                   size_t why_len)
{
    uint8_t *bytes = NULL;
    size_t len = 0;
    bool ok = shadow_load_patch(ctx, e, &bytes, &len);
    if (!ok) shadow_eval_why(why, why_len, "patch_bytes_unavailable_%s", e->id);
    if (ok) {
        uint8_t digest[32];
        zcl_sha3_256(bytes, len, digest);
        out->bytes_verified = memcmp(digest, e->patch_sha3, 32) == 0;
        ok = zcl_shadow_patch_analyze(e->component, bytes, len, &out->patch,
                                      why, why_len);
        out->bytes_verified =
            out->bytes_verified && ok && shadow_same_file_set(e, &out->patch);
    }
    free(bytes);
    return ok;
}

static bool shadow_evaluate_plan(const struct zcl_shadow_eval_ctx *ctx,
                                 const struct zcl_shadow_entry *e,
                                 struct zcl_devloop_plan *plan,
                                 struct zcl_shadow_result *out, char *why,
                                 size_t why_len)
{
    const char *reason = shadow_refusal(ctx, e, plan);
    bool refused = reason != NULL;
    if (refused)
        (void)snprintf(out->selector_reason, sizeof(out->selector_reason),
                       "%s", reason);
    struct shadow_marks m;
    bool ok = shadow_marks_init(&m) &&
              shadow_select(ctx, e, plan, refused, &m, &out->graph) &&
              shadow_count_build(ctx->root, e, out);
    if (!ok) {
        shadow_eval_why(why, why_len, "selector_unavailable_%s", e->id);
        shadow_marks_free(&m);
        return false;
    }
    struct shadow_pricing p = {
        ctx->weights,
        zcl_shadow_weights_median(ctx->weights,
                                  ZCL_SHADOW_OBLIGATION_TEST_GROUP),
        ctx->lint_premises,
        ctx->tally,
    };
    shadow_price(&p, &m, out);
    out->premise_fields = shadow_premise_fields(&out->patch, plan);
    shadow_scope(e, plan, refused, out);
    shadow_premise_counts(out);
    bool rule_ok = out->fallback == ZCL_SHADOW_FALLBACK_NONE &&
                   out->patch.contract_change == ZCL_SHADOW_CONTRACT_NONE &&
                   out->build_known && out->private_readers == 0;
    shadow_predict(&p, &m, rule_ok, out);
    uint32_t reused = out->groups_reference > out->predicted_groups
                          ? out->groups_reference - out->predicted_groups : 0;
    out->validation_cost_us = (uint64_t)reused * ctx->validation_ns / 1000u;
    shadow_marks_free(&m);
    return true;
}

static bool shadow_pricing_valid(const struct zcl_shadow_eval_ctx *ctx)
{
    const struct zcl_shadow_tally *t = ctx->tally;
    if (ctx->weights->count && !ctx->weights->rows) return false;
    if (ctx->lint_premises && ctx->lint_premises->count &&
        !ctx->lint_premises->rows) return false;
    return !t || (t->weights == ctx->weights && t->group_ms &&
                  t->group_entries && t->lint_ms && t->lint_entries &&
                  t->lint_premise_ms);
}

bool zcl_shadow_evaluate(const struct zcl_shadow_eval_ctx *ctx,
                         const struct zcl_shadow_entry *entry,
                         struct zcl_shadow_result *out, char *why,
                         size_t why_len)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    out->predict_mode = ZCL_SHADOW_PREDICT_ALL;
    out->fallback = ZCL_SHADOW_FALLBACK_UNKNOWN_SCOPE;
    if (!ctx || !ctx->root || !ctx->fixture_dir || !ctx->weights ||
        !zcl_shadow_entry_valid(entry) || !shadow_pricing_valid(ctx)) {
        shadow_eval_why(why, why_len, "invalid_shadow_input");
        return false;
    }
    (void)snprintf(out->id, sizeof(out->id), "%s", entry->id);
    (void)snprintf(out->component, sizeof(out->component), "%s",
                   entry->component);
    out->kind = entry->kind;
    if (!shadow_load_and_verify(ctx, entry, out, why, why_len)) return false;
    struct zcl_devloop_plan *plan =
        zcl_calloc(1, sizeof(*plan), "shadow_plan");
    if (!plan) return false;
    bool ok = shadow_evaluate_plan(ctx, entry, plan, out, why, why_len);
    free(plan);
    return ok;
}
