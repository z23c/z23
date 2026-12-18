/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Derive conservative use counts and path-bound registered-test evidence. */

#include "codeindex_inventory_internal.h"

#include "base/checked.h"
#include "platform/logical_cpu.h"
#include "util/safe_alloc.h"

#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#if defined(ZCL_TESTING)
static _Thread_local struct ci_inventory_include_work g_include_work;

void inv_include_work_reset(void)
{
    memset(&g_include_work, 0, sizeof(g_include_work));
}

struct ci_inventory_include_work codeindex_inventory_test_include_work(void)
{
    return g_include_work;
}
#endif

struct inv_ev_symbol_order { int index; const char *name; };
struct inv_ev_cap_order {
    int index;
    const char *token;
    const char *header;
    const char *base;
    size_t token_len;
    size_t header_len;
};
struct inv_ev_cap_index {
    struct inv_ev_cap_order *by_token;
    struct inv_ev_cap_order *by_header;
    struct inv_ev_cap_order *by_base;
    int count;
};
struct inv_ev_body_order { int index; const struct inv_body *body; };
struct inv_ev_body_mark { bool reached; char group[128]; };
struct inv_ev_resolved_ref { int from; int to; };
struct inv_ev_body_cap_pair { int body; int cap; };
struct inv_ev_body_caps { int *off; int *caps; };
struct inv_ev_file_body { int file_index; int body_index; const char *name; };
struct inv_ev_file_bodies { int *off; struct inv_ev_file_body *entries; };

static int inv_ev_str_idx_cmp(const char *a, int ai, const char *b, int bi)
{
    int c = strcmp(a, b);
    return c ? c : (ai > bi) - (ai < bi);
}

static int inv_ev_symbol_cmp(const void *a, const void *b)
{
    const struct inv_ev_symbol_order *x = a, *y = b;
    return inv_ev_str_idx_cmp(x->name, x->index, y->name, y->index);
}

/* qsort's base is declared nonnull; sorting 0 or 1 entries is a no-op. */
static void inv_ev_symbols_sort(struct inv_ev_symbol_order *v, int n)
{
    if (n > 1) qsort(v, (size_t)n, sizeof(*v), inv_ev_symbol_cmp);
}

static int inv_ev_cap_cmp(const void *a, const void *b)
{
    const struct inv_ev_cap_order *x = a, *y = b;
    return inv_ev_str_idx_cmp(x->token, x->index, y->token, y->index);
}

/* qsort's base is declared nonnull; sorting 0 or 1 entries is a no-op. */
static void inv_ev_caps_sort(struct inv_ev_cap_order *v, int n)
{
    if (n > 1) qsort(v, (size_t)n, sizeof(*v), inv_ev_cap_cmp);
}

static int inv_ev_ref_cmp(const void *a, const void *b)
{
    const struct inv_ref *x = a, *y = b;
    int c = strcmp(x->callee, y->callee);
    if (c) return c;
    if (x->file_index != y->file_index)
        return (x->file_index > y->file_index) -
               (x->file_index < y->file_index);
    if (x->line != y->line)
        return (x->line > y->line) - (x->line < y->line);
    return strcmp(x->enclosing, y->enclosing);
}

enum { INV_REF_SORT_CHUNKS = 16, INV_REF_SORT_PAR_MIN = 8192 };

struct inv_ref_sort_job { struct inv_ref *a; int lo; int hi; };

struct inv_ref_merge_job {
    const struct inv_ref *src;
    struct inv_ref *dst;
    int a0;
    int a1;
    int b0;
    int b1;
    int out;
};

static void *inv_ref_sort_worker(void *arg)
{
    struct inv_ref_sort_job *j = arg;
    if (j->hi - j->lo > 1)
        qsort(j->a + j->lo, (size_t)(j->hi - j->lo), sizeof(*j->a),
              inv_ev_ref_cmp);
    return NULL;
}

static void *inv_ref_merge_worker(void *arg)
{
    struct inv_ref_merge_job *j = arg;
    int i = j->a0, k = j->b0, w = j->out;
    while (i < j->a1 && k < j->b1) {
        if (inv_ev_ref_cmp(&j->src[i], &j->src[k]) <= 0)
            j->dst[w++] = j->src[i++];
        else
            j->dst[w++] = j->src[k++];
    }
    if (i < j->a1)
        memcpy(&j->dst[w], &j->src[i], (size_t)(j->a1 - i) * sizeof(*j->dst));
    if (k < j->b1)
        memcpy(&j->dst[w], &j->src[k], (size_t)(j->b1 - k) * sizeof(*j->dst));
    return NULL;
}

static void inv_run_jobs(void *(*fn)(void *), void *jobs, size_t stride,
                         int count)
{
    pthread_t th[INV_REF_SORT_CHUNKS];
    bool started[INV_REF_SORT_CHUNKS] = {false};
    unsigned char *base = jobs;
    for (int t = 1; t < count; t++) {
        /* raw-pthread-ok: short-burst sort worker, joined before return */
        started[t] = pthread_create(&th[t], NULL, fn, base + (size_t)t * stride) == 0;
    }
    fn(base);
    for (int t = 1; t < count; t++) {
        if (started[t]) (void)pthread_join(th[t], NULL);
        else fn(base + (size_t)t * stride);
    }
}

static int inv_ref_lower_bound(const struct inv_ref *a, int lo, int hi,
                               const struct inv_ref *key)
{
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (inv_ev_ref_cmp(&a[mid], key) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static void inv_refs_merge_round(const struct inv_ref *src,
                                 struct inv_ref *dst,
                                 const int *bounds, int step, int pairs)
{
    struct inv_ref_merge_job jobs[INV_REF_SORT_CHUNKS];
    for (int p = 0; p < pairs; p++) {
        int idx = p * step * 2;
        jobs[p] = (struct inv_ref_merge_job){
            .src = src, .dst = dst,
            .a0 = bounds[idx], .a1 = bounds[idx + step],
            .b0 = bounds[idx + step], .b1 = bounds[idx + step * 2],
            .out = bounds[idx]
        };
    }
    inv_run_jobs(inv_ref_merge_worker, jobs, sizeof(jobs[0]), pairs);
}

static void inv_refs_final_merge(const struct inv_ref *src,
                                 struct inv_ref *dst, int mid, int n)
{
    int q0 = mid / 4;
    int q1 = mid / 2;
    int q2 = (int)(((int64_t)mid * 3) / 4);
    int r0 = inv_ref_lower_bound(src, mid, n, &src[q0]);
    int r1 = inv_ref_lower_bound(src, r0, n, &src[q1]);
    int r2 = inv_ref_lower_bound(src, r1, n, &src[q2]);
    struct inv_ref_merge_job jobs[4] = {
        { src, dst, 0,  q0,  mid, r0, 0 },
        { src, dst, q0, q1,  r0,  r1, q0 + (r0 - mid) },
        { src, dst, q1, q2,  r1,  r2, q1 + (r1 - mid) },
        { src, dst, q2, mid, r2,  n,  q2 + (r2 - mid) }
    };
    inv_run_jobs(inv_ref_merge_worker, jobs, sizeof(jobs[0]), 4);
}

/* qsort's base is declared nonnull; sorting 0 or 1 entries is a no-op. */
static void inv_refs_sort(struct inv_ref *refs, int n)
{
    if (n <= 1) return;
    if (n < INV_REF_SORT_PAR_MIN || platform_available_cpu_count() <= 1u) {
        qsort(refs, (size_t)n, sizeof(*refs), inv_ev_ref_cmp);
        return;
    }
    size_t bytes = 0;
    struct inv_ref *tmp = zcl_size_mul((size_t)n, sizeof(*refs), &bytes)
        ? zcl_malloc(bytes, "ci_inventory_refs_sort_tmp") : NULL;
    if (!tmp) {
        qsort(refs, (size_t)n, sizeof(*refs), inv_ev_ref_cmp);
        return;
    }
    int bounds[INV_REF_SORT_CHUNKS + 1];
    struct inv_ref_sort_job sjobs[INV_REF_SORT_CHUNKS];
    for (int i = 0; i <= INV_REF_SORT_CHUNKS; i++)
        bounds[i] = (int)(((int64_t)n * i) / INV_REF_SORT_CHUNKS);
    for (int i = 0; i < INV_REF_SORT_CHUNKS; i++)
        sjobs[i] = (struct inv_ref_sort_job){ refs, bounds[i], bounds[i + 1] };
    inv_run_jobs(inv_ref_sort_worker, sjobs, sizeof(sjobs[0]),
                 INV_REF_SORT_CHUNKS);
    inv_refs_merge_round(refs, tmp, bounds, 1, 8);
    inv_refs_merge_round(tmp, refs, bounds, 2, 4);
    inv_refs_merge_round(refs, tmp, bounds, 4, 2);
    inv_refs_final_merge(tmp, refs, bounds[8], n);
    free(tmp);
}

static int inv_ev_body_cmp(const void *a, const void *b)
{
    const struct inv_ev_body_order *x = a, *y = b;
    int c = strcmp(x->body->name, y->body->name);
    if (c) return c;
    c = strcmp(x->body->path, y->body->path);
    if (c) return c;
    return (x->body->line > y->body->line) -
           (x->body->line < y->body->line);
}

/* qsort's base is declared nonnull; sorting 0 or 1 entries is a no-op. */
static void inv_ev_bodies_sort(struct inv_ev_body_order *v, int n)
{
    if (n > 1) qsort(v, (size_t)n, sizeof(*v), inv_ev_body_cmp);
}

static int inv_ev_name_lower(const struct inv_ev_symbol_order *order,
                             int count, const char *name)
{
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (strcmp(order[mid].name, name) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static int inv_ev_body_lower(const struct inv_ev_body_order *order,
                             int count, const char *name)
{
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (strcmp(order[mid].body->name, name) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static int inv_ev_cap_header_cmp(const void *a, const void *b)
{
    const struct inv_ev_cap_order *x = a, *y = b;
    return inv_ev_str_idx_cmp(x->header, x->index, y->header, y->index);
}

static int inv_ev_cap_base_cmp(const void *a, const void *b)
{
    const struct inv_ev_cap_order *x = a, *y = b;
    return inv_ev_str_idx_cmp(x->base, x->index, y->base, y->index);
}

static int inv_ev_cap_exact(const struct inv_ev_cap_order *order, int count,
                            const char *token)
{
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (strcmp(order[mid].token, token) < 0) lo = mid + 1;
        else hi = mid;
    }
    if (lo >= count || strcmp(order[lo].token, token) != 0 ||
        (lo + 1 < count && strcmp(order[lo + 1].token, token) == 0))
        return -1;
    return order[lo].index;
}

static int inv_ev_cap_by_header(const struct inv_ev_cap_order *by_header,
                                int count, const char *header)
{
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (strcmp(by_header[mid].header, header) < 0) lo = mid + 1;
        else hi = mid;
    }
    if (lo >= count || strcmp(by_header[lo].header, header) != 0) return -1;
    if (lo + 1 < count && strcmp(by_header[lo + 1].header, header) == 0)
        return -2;
    return by_header[lo].index;
}

static int inv_ev_cap_by_suffix(const struct inv_ev_cap_order *by_base,
                                int count, const char *token)
{
    const char *sl = strrchr(token, '/');
    const char *base = sl ? sl + 1 : token;
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (strcmp(by_base[mid].base, base) < 0) lo = mid + 1;
        else hi = mid;
    }
    int found = -1;
    size_t tn = strlen(token);
    for (int i = lo; i < count && strcmp(by_base[i].base, base) == 0; i++) {
        const char *candidate = by_base[i].token;
        size_t cn = by_base[i].token_len;
        if (cn < tn || strcmp(candidate + cn - tn, token) != 0 ||
            (cn > tn && candidate[cn - tn - 1] != '/')) continue;
        if (found >= 0) return -1;
        found = by_base[i].index;
    }
    return found;
}

static int inv_ev_resolve_include(const struct inv_scan *scan,
                                  const struct inv_ev_cap_index *ci,
                                  int file_index, const char *token)
{
#if defined(ZCL_TESTING)
    g_include_work.resolver_calls++;
#endif
    int exact = inv_ev_cap_exact(ci->by_token, ci->count, token);
    if (exact >= 0) return exact;
    char relative[512];
    inv_cpy(relative, sizeof(relative), scan->files[file_index].path);
    char *slash = strrchr(relative, '/');
    if (slash) {
        slash[1] = '\0';
        size_t used = strlen(relative), add = strlen(token);
        if (used + add + 1 < sizeof(relative)) {
            memcpy(relative + used, token, add + 1);
            int found = inv_ev_cap_by_header(ci->by_header, ci->count, relative);
            if (found != -1) return found == -2 ? -1 : found;
        }
    }
    return inv_ev_cap_by_suffix(ci->by_base, ci->count, token);
}

static void inv_ev_bit_set(uint8_t *bits, size_t stride, int cap, int file)
{
    size_t bit = (size_t)cap * stride * 8u + (size_t)file;
    bits[bit / 8u] |= (uint8_t)(1u << (bit % 8u));
}

static bool inv_ev_bit_get(const uint8_t *bits, size_t stride,
                           int cap, int file)
{
    size_t bit = (size_t)cap * stride * 8u + (size_t)file;
    return (bits[bit / 8u] & (uint8_t)(1u << (bit % 8u))) != 0;
}

static bool inv_ev_same_target(const struct ci_inventory_symbol *a,
                               const struct ci_inventory_symbol *b)
{
    if (a->definition_path[0] || b->definition_path[0])
        return a->definition_line == b->definition_line &&
               strcmp(a->definition_path, b->definition_path) == 0;
    return a->declaration_line == b->declaration_line &&
           strcmp(a->declaration_path, b->declaration_path) == 0;
}

static bool inv_ev_target_visible(const struct inv_scan *scan,
                                  const struct ci_inventory_report *report,
                                  const int *cap_for_symbol,
                                  const uint8_t *cap_files, size_t stride,
                                  int symbol, int file)
{
    if (strcmp(report->symbols[symbol].definition_path,
               scan->files[file].path) == 0)
        return true;
    return inv_ev_bit_get(cap_files, stride, cap_for_symbol[symbol], file);
}

static bool inv_ev_count_alloc_failed(int symbol_count, int nc, size_t stride,
                                      const struct inv_ev_symbol_order *symbols,
                                      const uint8_t *cap_files)
{
    return (symbol_count && !symbols) || (nc && stride && !cap_files);
}

static int inv_ev_collect_functions(const struct ci_inventory_report *report,
                                    struct inv_ev_symbol_order *symbols)
{
    int function_count = 0;
    for (int i = 0; i < report->symbol_count; i++) {
        if (report->symbols[i].kind != 'T' && report->symbols[i].kind != 't')
            continue;
        symbols[function_count].index = i;
        symbols[function_count++].name = report->symbols[i].name;
    }
    return function_count;
}

static void inv_ev_fill_cap_order(const struct ci_inventory_report *report,
                                  struct inv_ev_cap_order *caps, int nc)
{
    for (int i = 0; i < nc; i++) {
        caps[i].index = i;
        caps[i].token = report->capabilities[i].include_token;
        caps[i].header = report->capabilities[i].header;
        const char *sl = strrchr(caps[i].token, '/');
        caps[i].base = sl ? sl + 1 : caps[i].token;
        caps[i].token_len = strlen(caps[i].token);
        caps[i].header_len = strlen(caps[i].header);
    }
}

static void inv_ev_cap_index_free(struct inv_ev_cap_index *ci)
{
    free(ci->by_token);
    free(ci->by_header);
    free(ci->by_base);
    memset(ci, 0, sizeof(*ci));
}

static bool inv_ev_cap_index_build(const struct ci_inventory_report *report,
                                   struct inv_ev_cap_index *ci)
{
    int nc = report->capability_count;
    memset(ci, 0, sizeof(*ci));
    ci->count = nc;
    if (nc <= 0) return true;
    size_t bytes = (size_t)nc * sizeof(*ci->by_token);
    ci->by_token = zcl_malloc(bytes, "ci_inventory_evidence_caps");
    ci->by_header = zcl_malloc(bytes, "ci_inventory_evidence_caps_hdr");
    ci->by_base = zcl_malloc(bytes, "ci_inventory_evidence_caps_base");
    if (!ci->by_token || !ci->by_header || !ci->by_base) {
        inv_ev_cap_index_free(ci);
        return false;
    }
    inv_ev_fill_cap_order(report, ci->by_token, nc);
    memcpy(ci->by_header, ci->by_token, bytes);
    memcpy(ci->by_base, ci->by_token, bytes);
    inv_ev_caps_sort(ci->by_token, nc);
    if (nc > 1) {
        qsort(ci->by_header, (size_t)nc, sizeof(*ci->by_header),
              inv_ev_cap_header_cmp);
        qsort(ci->by_base, (size_t)nc, sizeof(*ci->by_base),
              inv_ev_cap_base_cmp);
    }
    return true;
}

static void inv_ev_record_include_uses(struct inv_scan *scan,
                                       struct ci_inventory_report *report,
                                       const struct inv_ev_cap_index *ci,
                                       uint8_t *cap_files, size_t stride)
{
    for (int i = 0; i < scan->include_count; i++) {
        const struct inv_include *inc = &scan->includes[i];
        int cap = inv_ev_resolve_include(scan, ci, inc->file_index, inc->token);
        scan->includes[i].resolved_cap = cap;
        if (cap < 0) { report->unresolved_include_sites++; continue; }
        if (!scan->files[inc->file_index].is_example)
            inv_ev_bit_set(cap_files, stride, cap, inc->file_index);
    }
}

static int inv_ev_ref_run_end(const struct inv_ref *refs, int ref_count,
                              int ri)
{
    int end = ri + 1;
    while (end < ref_count &&
           strcmp(refs[end].callee, refs[ri].callee) == 0 &&
           refs[end].file_index == refs[ri].file_index)
        end++;
    return end;
}

static int inv_ev_function_name_end(const struct inv_ev_symbol_order *symbols,
                                    int function_count, int begin,
                                    const char *name)
{
    int finish = begin;
    while (finish < function_count &&
           strcmp(symbols[finish].name, name) == 0)
        finish++;
    return finish;
}

static bool inv_ev_functions_one_target(
    const struct ci_inventory_report *report,
    const struct inv_ev_symbol_order *symbols, int begin, int finish,
    int first)
{
    for (int i = begin + 1; i < finish; i++)
        if (!inv_ev_same_target(&report->symbols[first],
                                &report->symbols[symbols[i].index]))
            return false;
    return true;
}

static int inv_ev_visible_symbol_choice(
    const struct inv_scan *scan, struct ci_inventory_report *report,
    const int *cap_for_symbol, const struct inv_ev_symbol_order *symbols,
    int begin, int finish, const uint8_t *cap_files, size_t stride, int ri)
{
    int chosen = -1;
    for (int i = begin; i < finish; i++) {
        int candidate = symbols[i].index;
        if (!inv_ev_target_visible(scan, report, cap_for_symbol,
                                   cap_files, stride, candidate,
                                   scan->refs[ri].file_index))
            continue;
        if (chosen < 0) chosen = candidate;
        else if (!inv_ev_same_target(&report->symbols[chosen],
                                     &report->symbols[candidate])) {
            chosen = -2; break;
        }
    }
    if (chosen < 0) report->ambiguous_symbol_use_sites++;
    return chosen;
}

static void inv_ev_add_symbol_use_counts(
    const struct inv_scan *scan, struct ci_inventory_report *report,
    const int *cap_for_symbol, const struct inv_ev_symbol_order *symbols,
    int begin, int finish, int first, int chosen, bool one_target,
    uint8_t *cap_files, size_t stride, int ri)
{
    int target = one_target ? first : chosen;
    for (int i = begin; i < finish; i++) {
        int index = symbols[i].index;
        if (!inv_ev_same_target(&report->symbols[target],
                                &report->symbols[index]))
            continue;
        struct ci_inventory_symbol *symbol = &report->symbols[index];
        const struct inv_file *file =
            &scan->files[scan->refs[ri].file_index];
        if (file->is_test) {
            symbol->test_use_files++;
            if (symbol->test_evidence == CI_INVENTORY_TEST_NONE)
                symbol->test_evidence = CI_INVENTORY_TEST_SOURCE_ONLY;
        } else if (!file->is_example) symbol->production_use_files++;
        if (!file->is_example)
            inv_ev_bit_set(cap_files, stride, cap_for_symbol[index],
                           scan->refs[ri].file_index);
    }
}

static int inv_ev_count_ref_run(const struct inv_scan *scan,
                                struct ci_inventory_report *report,
                                const int *cap_for_symbol,
                                const struct inv_ev_symbol_order *symbols,
                                int function_count, uint8_t *cap_files,
                                size_t stride, int ri)
{
    int end = inv_ev_ref_run_end(scan->refs, scan->ref_count, ri);
    int begin = inv_ev_name_lower(symbols, function_count,
                                  scan->refs[ri].callee);
    int finish = inv_ev_function_name_end(symbols, function_count, begin,
                                          scan->refs[ri].callee);
    if (begin < finish) {
        int first = symbols[begin].index;
        bool one_target = inv_ev_functions_one_target(report, symbols,
                                                      begin, finish, first);
        int chosen = -1;
        if (!one_target)
            chosen = inv_ev_visible_symbol_choice(
                scan, report, cap_for_symbol, symbols, begin, finish,
                cap_files, stride, ri);
        if (one_target || chosen >= 0)
            inv_ev_add_symbol_use_counts(
                scan, report, cap_for_symbol, symbols, begin, finish,
                first, chosen, one_target, cap_files, stride, ri);
    }
    return end;
}

static void inv_ev_add_cap_use_counts(const struct inv_scan *scan,
                                      struct ci_inventory_report *report,
                                      const uint8_t *cap_files, size_t stride,
                                      int nc)
{
    for (int cap = 0; cap < nc; cap++) for (int file = 0;
         file < scan->file_count; file++) {
        if (!inv_ev_bit_get(cap_files, stride, cap, file)) continue;
        if (scan->files[file].is_test) report->capabilities[cap].test_use_files++;
        else if (!scan->files[file].is_example)
            report->capabilities[cap].production_use_files++;
    }
}

bool inv_count_uses(struct inv_scan *scan,
                    struct ci_inventory_report *report,
                    const int *cap_for_symbol)
{
#if defined(ZCL_TESTING)
    g_include_work.include_sites = (uint64_t)scan->include_count;
#endif
    int nc = report->capability_count;
    struct inv_ev_symbol_order *symbols = zcl_malloc(
        (size_t)report->symbol_count * sizeof(*symbols),
        "ci_inventory_evidence_symbols");
    struct inv_ev_cap_index ci = {0};
    size_t stride = ((size_t)scan->file_count + 7u) / 8u;
    uint8_t *cap_files = zcl_calloc((size_t)nc, stride,
                                    "ci_inventory_cap_file_bits");
    if (inv_ev_count_alloc_failed(report->symbol_count, nc, stride,
                                  symbols, cap_files) ||
        !inv_ev_cap_index_build(report, &ci)) {
        free(symbols); inv_ev_cap_index_free(&ci); free(cap_files);
        return false;
    }
    int function_count = inv_ev_collect_functions(report, symbols);
    inv_ev_symbols_sort(symbols, function_count);
    inv_ev_record_include_uses(scan, report, &ci, cap_files, stride);
    inv_refs_sort(scan->refs, scan->ref_count);
    for (int ri = 0; ri < scan->ref_count;)
        ri = inv_ev_count_ref_run(scan, report, cap_for_symbol, symbols,
                                  function_count, cap_files, stride, ri);
    inv_ev_add_cap_use_counts(scan, report, cap_files, stride, nc);
    free(symbols); inv_ev_cap_index_free(&ci); free(cap_files);
    return true;
}

static int inv_ev_body_in_file(const struct inv_ev_body_order *order,
                               int begin, int end, int file)
{
    int found = -1;
    for (int i = begin; i < end; i++) {
        if (order[i].body->file_index != file) continue;
        if (found >= 0) return -1;
        found = order[i].index;
    }
    return found;
}

static int inv_ev_body_cap_pair_cmp(const void *a, const void *b)
{
    const struct inv_ev_body_cap_pair *x = a, *y = b;
    if (x->body != y->body) return (x->body > y->body) - (x->body < y->body);
    return (x->cap > y->cap) - (x->cap < y->cap);
}

static int inv_ev_body_name_path_lower(const struct inv_ev_body_order *order,
                                       int count, const char *name,
                                       const char *path)
{
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        int c = strcmp(order[mid].body->name, name);
        if (!c) c = strcmp(order[mid].body->path, path);
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static void inv_ev_body_caps_free(struct inv_ev_body_caps *bc)
{
    free(bc->off);
    free(bc->caps);
    memset(bc, 0, sizeof(*bc));
}

static bool inv_ev_body_cap_pair_push(struct inv_ev_body_cap_pair **pairs,
                                      int *count, int *cap, int body, int c)
{
    if (*count == *cap) {
        if (*cap > INT_MAX / 2) return false;
        int ncap = *cap ? *cap * 2 : 1024;
        size_t bytes = 0;
        if (!zcl_size_mul((size_t)ncap, sizeof(**pairs), &bytes)) return false;
        void *p = zcl_realloc(*pairs, bytes, "ci_inventory_body_cap_pairs");
        if (!p) return false;
        *pairs = p;
        *cap = ncap;
    }
    (*pairs)[*count].body = body;
    (*pairs)[*count].cap = c;
    (*count)++;
    return true;
}

static bool inv_ev_collect_body_cap_pairs(
    const struct ci_inventory_report *report,
    const struct inv_ev_body_order *order, int body_count,
    struct inv_ev_body_cap_pair **out_pairs, int *out_count)
{
    struct inv_ev_body_cap_pair *pairs = NULL;
    int count = 0, cap = 0;
    for (int c = 0; c < report->capability_count; c++) {
        const struct ci_inventory_capability *cp = &report->capabilities[c];
        for (int i = cp->symbol_offset; i < cp->symbol_offset + cp->symbol_count; i++) {
            const struct ci_inventory_symbol *s = &report->symbols[i];
            if ((s->kind != 'T' && s->kind != 't') || !s->definition_path[0])
                continue;
            int at = inv_ev_body_name_path_lower(order, body_count, s->name,
                                                 s->definition_path);
            for (; at < body_count &&
                   strcmp(order[at].body->name, s->name) == 0 &&
                   strcmp(order[at].body->path, s->definition_path) == 0; at++) {
                if (!inv_ev_body_cap_pair_push(&pairs, &count, &cap,
                                               order[at].index, c)) {
                    free(pairs);
                    return false;
                }
            }
        }
    }
    *out_pairs = pairs;
    *out_count = count;
    return true;
}

static int inv_ev_dedup_body_cap_pairs(struct inv_ev_body_cap_pair *pairs,
                                       int count)
{
    if (count > 1)
        qsort(pairs, (size_t)count, sizeof(*pairs), inv_ev_body_cap_pair_cmp);
    int uniq = 0;
    for (int i = 0; i < count; i++) {
        if (uniq > 0 && pairs[uniq - 1].body == pairs[i].body &&
            pairs[uniq - 1].cap == pairs[i].cap)
            continue;
        pairs[uniq++] = pairs[i];
    }
    return uniq;
}

static bool inv_ev_body_caps_build(const struct ci_inventory_report *report,
                                   const struct inv_ev_body_order *order,
                                   int body_count, struct inv_ev_body_caps *bc)
{
    memset(bc, 0, sizeof(*bc));
    bc->off = zcl_calloc((size_t)body_count + 1u, sizeof(*bc->off),
                         "ci_inventory_body_cap_off");
    if (!bc->off) return false;
    struct inv_ev_body_cap_pair *pairs = NULL;
    int count = 0;
    if (!inv_ev_collect_body_cap_pairs(report, order, body_count,
                                       &pairs, &count)) {
        inv_ev_body_caps_free(bc);
        return false;
    }
    int uniq = inv_ev_dedup_body_cap_pairs(pairs, count);
    if (uniq > 0) {
        bc->caps = zcl_malloc((size_t)uniq * sizeof(*bc->caps),
                              "ci_inventory_body_caps");
        if (!bc->caps) {
            free(pairs);
            inv_ev_body_caps_free(bc);
            return false;
        }
    }
    for (int i = 0; i < uniq; i++) bc->off[pairs[i].body + 1]++;
    for (int b = 0; b < body_count; b++) bc->off[b + 1] += bc->off[b];
    for (int i = 0; i < uniq; i++) bc->caps[i] = pairs[i].cap;
    free(pairs);
    return true;
}

static void inv_ev_file_bodies_free(struct inv_ev_file_bodies *fb)
{
    free(fb->off);
    free(fb->entries);
    memset(fb, 0, sizeof(*fb));
}

static int inv_ev_file_body_name_cmp(const void *a, const void *b)
{
    const struct inv_ev_file_body *x = a, *y = b;
    return strcmp(x->name, y->name);
}

static void inv_ev_file_bodies_fill_sort(const struct inv_scan *scan,
                                         struct inv_ev_file_bodies *fb,
                                         int *cursor)
{
    int nf = scan->file_count, nb = scan->body_count;
    for (int i = 0; i < nb; i++) {
        int fi = scan->bodies[i].file_index;
        if (fi < 0 || fi >= nf) continue;
        int pos = cursor[fi]++;
        fb->entries[pos] = (struct inv_ev_file_body){
            .file_index = fi, .body_index = i, .name = scan->bodies[i].name
        };
    }
    for (int f = 0; f < nf; f++) {
        int cnt = fb->off[f + 1] - fb->off[f];
        if (cnt > 1)
            qsort(fb->entries + fb->off[f], (size_t)cnt, sizeof(*fb->entries),
                  inv_ev_file_body_name_cmp);
    }
}

static bool inv_ev_file_bodies_build(const struct inv_scan *scan,
                                     struct inv_ev_file_bodies *fb)
{
    memset(fb, 0, sizeof(*fb));
    int nf = scan->file_count, nb = scan->body_count;
    fb->off = zcl_calloc((size_t)nf + 1u, sizeof(*fb->off),
                         "ci_inventory_file_body_off");
    if (!fb->off) return false;
    if (nb > 0) {
        fb->entries = zcl_malloc((size_t)nb * sizeof(*fb->entries),
                                 "ci_inventory_file_bodies");
        if (!fb->entries) { inv_ev_file_bodies_free(fb); return false; }
    }
    for (int i = 0; i < nb; i++) {
        int fi = scan->bodies[i].file_index;
        if (fi >= 0 && fi < nf) fb->off[fi + 1]++;
    }
    for (int f = 0; f < nf; f++) fb->off[f + 1] += fb->off[f];
    int *cursor = nf > 0 ? zcl_malloc((size_t)nf * sizeof(*cursor),
                                      "ci_inventory_file_body_cur") : NULL;
    if (nf > 0 && !cursor) { inv_ev_file_bodies_free(fb); return false; }
    if (nf > 0) memcpy(cursor, fb->off, (size_t)nf * sizeof(*cursor));
    inv_ev_file_bodies_fill_sort(scan, fb, cursor);
    free(cursor);
    return true;
}

static int inv_ev_file_body_unique(const struct inv_ev_file_bodies *fb,
                                   int file_count, int file_index,
                                   const char *name)
{
    if (file_index < 0 || file_index >= file_count) return -1;
    int lo = fb->off[file_index], hi = fb->off[file_index + 1];
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (strcmp(fb->entries[mid].name, name) < 0) lo = mid + 1;
        else hi = mid;
    }
    if (lo >= fb->off[file_index + 1] ||
        strcmp(fb->entries[lo].name, name) != 0)
        return -1;
    if (lo + 1 < fb->off[file_index + 1] &&
        strcmp(fb->entries[lo + 1].name, name) == 0)
        return -1;
    return fb->entries[lo].body_index;
}

static int inv_ev_resolve_body(const struct inv_ev_body_order *order,
                               int body_count,
                               const struct inv_ev_body_caps *bc,
                               const struct inv_ev_file_bodies *fb,
                               int file_count,
                               const uint8_t *cap_files, size_t stride,
                               const char *name, int caller_file)
{
    int fast = inv_ev_file_body_unique(fb, file_count, caller_file, name);
    if (fast >= 0) return fast;
    int begin = inv_ev_body_lower(order, body_count, name), end = begin;
    while (end < body_count && strcmp(order[end].body->name, name) == 0) end++;
    if (begin == end) return -1;
    int local = inv_ev_body_in_file(order, begin, end, caller_file);
    if (local >= 0) return local;
    if (end == begin + 1) return order[begin].index;
    if (caller_file < 0) return -1;
    int found = -1;
    for (int i = begin; i < end; i++) {
        int bidx = order[i].index;
        bool visible = false;
        for (int k = bc->off[bidx]; k < bc->off[bidx + 1]; k++) {
            if (inv_ev_bit_get(cap_files, stride, bc->caps[k], caller_file)) {
                visible = true;
                break;
            }
        }
        if (!visible) continue;
        if (found >= 0 && found != bidx) return -1;
        found = bidx;
    }
    return found;
}

static int inv_ev_resolve_caller(const struct inv_ev_body_order *order,
                                 int body_count,
                                 const struct inv_ev_body_caps *bc,
                                 const struct inv_ev_file_bodies *fb,
                                 int file_count,
                                 const uint8_t *cap_files, size_t stride,
                                 const struct inv_ref *ref,
                                 const char **last_name, int *last_file,
                                 int *last_result)
{
    if (*last_name && *last_file == ref->file_index &&
        strcmp(*last_name, ref->enclosing) == 0)
        return *last_result;
    *last_name = ref->enclosing;
    *last_file = ref->file_index;
    *last_result = inv_ev_resolve_body(order, body_count, bc, fb, file_count,
                                       cap_files, stride, ref->enclosing,
                                       ref->file_index);
    return *last_result;
}

/* Body lookup depends only on the frozen scan and include visibility.
 * Resolve each edge once before fixed-point propagation; -2 means the
 * callee has no body, while -1 retains an ambiguous body candidate. */
static struct inv_ev_resolved_ref *inv_ev_resolve_refs(
    const struct inv_scan *scan, const struct inv_ev_body_order *order,
    const struct inv_ev_body_caps *bc, const struct inv_ev_file_bodies *fb,
    const uint8_t *cap_files, size_t stride)
{
    struct inv_ev_resolved_ref *edges = zcl_malloc(
        (size_t)scan->ref_count * sizeof(*edges),
        "ci_inventory_resolved_refs");
    if (scan->ref_count && !edges) return NULL;
    const struct inv_ref *previous = NULL;
    const char *last_name = NULL;
    int previous_to = -2, last_file = -1, last_result = -1;
    for (int i = 0; i < scan->ref_count; i++) {
        edges[i].from = -1;
        edges[i].to = -2;
        if (!scan->refs[i].enclosing[0]) continue;
        edges[i].from = inv_ev_resolve_caller(order, scan->body_count, bc, fb,
            scan->file_count, cap_files, stride, &scan->refs[i], &last_name,
            &last_file, &last_result);
        if (edges[i].from < 0) continue;
        /* References are sorted by callee and file. Retain missing and
         * ambiguous results too; visibility is frozen for this call. */
        if (previous && previous->file_index == scan->refs[i].file_index &&
            strcmp(previous->callee, scan->refs[i].callee) == 0) {
            edges[i].to = previous_to;
            continue;
        }
        previous = &scan->refs[i];
        previous_to = -2;
        int fast_to = inv_ev_file_body_unique(fb, scan->file_count,
                                              scan->refs[i].file_index,
                                              scan->refs[i].callee);
        if (fast_to >= 0) {
            edges[i].to = fast_to;
            previous_to = fast_to;
            continue;
        }
        int begin = inv_ev_body_lower(order, scan->body_count,
                                      scan->refs[i].callee);
        if (begin >= scan->body_count ||
            strcmp(order[begin].body->name, scan->refs[i].callee) != 0)
            continue;
        edges[i].to = inv_ev_resolve_body(order, scan->body_count, bc, fb,
            scan->file_count, cap_files, stride, scan->refs[i].callee,
            scan->refs[i].file_index);
        previous_to = edges[i].to;
    }
    return edges;
}

static bool inv_ev_root_gap_push(struct ci_inventory_report *report,
                                 const struct inv_registered_group *group,
                                 const char *reason, const char *proof)
{
    int n = report->test_root_gap_count;
    if (!inv_report_array_grow((void **)&report->test_root_gaps,
                               &report->test_root_gap_cap, n,
                               sizeof(*report->test_root_gaps),
                               "ci_inventory_test_root_gaps"))
        return false;
    struct ci_inventory_test_root_gap *gap = &report->test_root_gaps[n];
    memset(gap, 0, sizeof(*gap));
    inv_cpy(gap->group, sizeof(gap->group), group->name);
    inv_cpy(gap->root_symbol, sizeof(gap->root_symbol), group->root_symbol);
    inv_cpy(gap->reason, sizeof(gap->reason), reason);
    inv_cpy(gap->verdict, sizeof(gap->verdict), "UNPROVEN");
    inv_cpy(gap->proof_needed, sizeof(gap->proof_needed), proof);
    report->test_root_gap_count++;
    return true;
}

static bool inv_ev_resolved_include_files(const struct inv_scan *scan,
                                           int cap_count, uint8_t *cap_files,
                                           size_t stride)
{
    for (int i = 0; i < scan->include_count; i++) {
        const struct inv_include *inc = &scan->includes[i];
        if (inc->resolved_cap < -1 || inc->resolved_cap >= cap_count)
            return false;
        if (inc->resolved_cap >= 0)
            inv_ev_bit_set(cap_files, stride, inc->resolved_cap, inc->file_index);
    }
    return true;
}

static bool inv_ev_reach_alloc_failed(int body_count, int cap_count,
                                      size_t stride,
                                      const struct inv_ev_body_order *order,
                                      const struct inv_ev_body_mark *marks,
                                      const uint8_t *cap_files)
{
    return (body_count && (!order || !marks)) ||
           (cap_count && stride && !cap_files);
}

static void inv_ev_fill_body_order(const struct inv_scan *scan,
                                   struct inv_ev_body_order *order)
{
    for (int i = 0; i < scan->body_count; i++) {
        order[i].index = i; order[i].body = &scan->bodies[i];
    }
}

static int inv_ev_body_name_end(const struct inv_ev_body_order *order,
                                int body_count, int begin, const char *name)
{
    int end = begin;
    while (end < body_count && strcmp(order[end].body->name, name) == 0)
        end++;
    return end;
}

static bool inv_ev_bind_registered_roots(const struct inv_scan *scan,
                                         struct ci_inventory_report *report,
                                         const struct inv_ev_body_order *order,
                                         struct inv_ev_body_mark *marks)
{
    for (int i = 0; i < scan->group_count; i++) {
        int begin = inv_ev_body_lower(order, scan->body_count,
                                      scan->groups[i].root_symbol);
        int end = inv_ev_body_name_end(order, scan->body_count, begin,
                                       scan->groups[i].root_symbol);
        if (end == begin + 1) {
            int at = order[begin].index;
            marks[at].reached = true;
            inv_cpy(marks[at].group, sizeof(marks[at].group),
                    scan->groups[i].name);
            report->registered_test_roots_found++;
        } else if (begin == end) {
            if (!inv_ev_root_gap_push(report, &scan->groups[i],
                    "body_not_found_or_macro_generated",
                    "run the C preprocessor on the registered test source with the same build definitions, then link the resulting test entry function to this test group"))
                return false;
            report->registered_test_roots_missing++;
        } else {
            if (!inv_ev_root_gap_push(report, &scan->groups[i],
                    "multiple_conditional_or_duplicate_bodies",
                    "run the C preprocessor on the registered test source for the selected platform, then link exactly one resulting test entry function to this test group"))
                return false;
            report->ambiguous_registered_test_roots++;
        }
    }
    return true;
}

static void inv_ev_propagate_reached(const struct inv_scan *scan,
                                     const struct inv_ev_resolved_ref *edges,
                                     struct inv_ev_body_mark *marks)
{
    bool changed;
    int rounds = 0;
    do {
        changed = false;
        for (int i = 0; i < scan->ref_count; i++) {
            int from = edges[i].from;
            if (from < 0 || !marks[from].reached) continue;
            int to = edges[i].to;
            if (to < 0 || marks[to].reached) continue;
            marks[to].reached = true;
            inv_cpy(marks[to].group, sizeof(marks[to].group), marks[from].group);
            changed = true;
        }
        rounds++;
    } while (changed && rounds <= scan->body_count);
}

static void inv_ev_count_ambiguous_edges(
    struct ci_inventory_report *report,
    const struct inv_ev_resolved_ref *edges,
    const struct inv_ev_body_mark *marks, int ref_count)
{
    for (int i = 0; i < ref_count; i++) {
        int from = edges[i].from;
        if (from < 0 || !marks[from].reached) continue;
        if (edges[i].to == -1)
            report->ambiguous_test_call_edges++;
    }
}

static int inv_ev_symbol_body_index(const struct inv_ev_body_order *order,
                                    int body_count, int begin,
                                    const struct ci_inventory_symbol *symbol)
{
    int found = -1;
    for (int at = begin; at < body_count &&
         strcmp(order[at].body->name, symbol->name) == 0; at++) {
        const struct inv_body *body = order[at].body;
        if (strcmp(body->path, symbol->definition_path) != 0) continue;
        if (found >= 0) { found = -2; break; }
        found = order[at].index;
    }
    return found;
}

static void inv_ev_apply_registered_reach(
    const struct inv_scan *scan, struct ci_inventory_report *report,
    const struct inv_ev_body_order *order,
    const struct inv_ev_body_mark *marks)
{
    for (int i = 0; i < report->symbol_count; i++) {
        struct ci_inventory_symbol *symbol = &report->symbols[i];
        if ((symbol->kind != 'T' && symbol->kind != 't') ||
            !symbol->definition_path[0]) continue;
        int begin = inv_ev_body_lower(order, scan->body_count, symbol->name);
        int found = inv_ev_symbol_body_index(order, scan->body_count, begin,
                                             symbol);
        if (found < 0 || !marks[found].reached) continue;
        symbol->test_evidence = CI_INVENTORY_TEST_REGISTERED_REACHABLE;
        inv_cpy(symbol->registered_test_group,
                sizeof(symbol->registered_test_group), marks[found].group);
    }
}

/* Headers and files follow the same sorted scan order. Keep the first
 * matching test available for every public header in the package. */
static bool inv_ev_package_test(const struct inv_scan *scan, const char *header,
                                int *cursor)
{
    size_t n = inv_commons_pkg_prefix(header);
    if (!n || strncmp(header + n, "include/", 8) != 0) return false;
    for (; *cursor < scan->file_count; (*cursor)++) {
        const struct inv_file *file = &scan->files[*cursor];
        int cmp = strncmp(file->path, header, n);
        if (cmp > 0) break;
        if (cmp == 0 && file->is_test && !file->is_header &&
            strncmp(file->path + n, "tests/", 6) == 0) return true;
    }
    return false;
}

/* The registered harness compiles package tests as separate executables,
 * so their entry points have no call edge from the harness. */
static void inv_ev_apply_package_tests(const struct inv_scan *scan,
                                       struct ci_inventory_report *report)
{
    static const char group[] = "commons_package_tests";
    int g = 0;
    while (g < scan->group_count && strcmp(scan->groups[g].name, group) != 0)
        g++;
    if (g == scan->group_count) return;
    int cursor = 0;
    for (int c = 0; c < report->capability_count; c++) {
        const struct ci_inventory_capability *cap = &report->capabilities[c];
        if (!inv_ev_package_test(scan, cap->header, &cursor)) continue;
        for (int i = 0; i < cap->symbol_count; i++) {
            struct ci_inventory_symbol *s = &report->symbols[cap->symbol_offset + i];
            if (s->kind != 'T' && s->kind != 't') continue;
            if (s->test_evidence == CI_INVENTORY_TEST_REGISTERED_REACHABLE)
                continue;
            s->test_evidence = CI_INVENTORY_TEST_REGISTERED_REACHABLE;
            inv_cpy(s->registered_test_group, sizeof(s->registered_test_group), group);
        }
    }
}

static void inv_ev_count_registered_caps(struct ci_inventory_report *report)
{
    for (int c = 0; c < report->capability_count; c++) {
        struct ci_inventory_capability *cap = &report->capabilities[c];
        for (int i = cap->symbol_offset; i < cap->symbol_offset + cap->symbol_count;
             i++) if (report->symbols[i].test_evidence ==
                      CI_INVENTORY_TEST_REGISTERED_REACHABLE)
            cap->registered_test_symbols++;
    }
}

bool inv_registered_reachability(const struct inv_scan *scan,
                                 struct ci_inventory_report *report)
{
    struct inv_ev_body_order *order = zcl_malloc(
        (size_t)scan->body_count * sizeof(*order), "ci_inventory_body_evidence");
    struct inv_ev_body_mark *marks = zcl_calloc(
        (size_t)scan->body_count, sizeof(*marks), "ci_inventory_body_marks");
    size_t stride = ((size_t)scan->file_count + 7u) / 8u;
    uint8_t *cap_files = zcl_calloc((size_t)report->capability_count, stride,
                                    "ci_inventory_test_cap_files");
    if (inv_ev_reach_alloc_failed(scan->body_count, report->capability_count,
                                  stride, order, marks, cap_files)) {
        free(order); free(marks); free(cap_files); return false;
    }
    inv_ev_fill_body_order(scan, order);
    inv_ev_bodies_sort(order, scan->body_count);
    if (!inv_ev_resolved_include_files(scan, report->capability_count,
                                       cap_files, stride)) {
        free(order); free(marks); free(cap_files);
        return false;
    }
    if (!inv_ev_bind_registered_roots(scan, report, order, marks)) {
        free(order); free(marks); free(cap_files);
        return false;
    }
    struct inv_ev_body_caps bc = {0};
    struct inv_ev_file_bodies fb = {0};
    if (!inv_ev_body_caps_build(report, order, scan->body_count, &bc) ||
        !inv_ev_file_bodies_build(scan, &fb)) {
        inv_ev_body_caps_free(&bc); inv_ev_file_bodies_free(&fb);
        free(order); free(marks); free(cap_files);
        return false;
    }
    struct inv_ev_resolved_ref *edges = inv_ev_resolve_refs(scan, order, &bc,
        &fb, cap_files, stride);
    inv_ev_body_caps_free(&bc);
    inv_ev_file_bodies_free(&fb);
    if (scan->ref_count && !edges) {
        free(order); free(marks); free(cap_files);
        return false;
    }
    inv_ev_propagate_reached(scan, edges, marks);
    inv_ev_count_ambiguous_edges(report, edges, marks, scan->ref_count);
    inv_ev_apply_registered_reach(scan, report, order, marks);
    inv_ev_apply_package_tests(scan, report);
    inv_ev_count_registered_caps(report);
    free(order); free(marks); free(cap_files); free(edges);
    return true;
}
