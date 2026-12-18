/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: alias expansion for `code have` query terms. A short acronym and
 * the words it abbreviates name the same thing in different files (mmr.c vs
 * "Merkle Mountain Range"); a question uses one, the code the other. */

#include "codeindex_capability_alias.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Synonym sets over STEMMED words. Any member of a set found in the query
 * brings the other members in as alternates for that same term. */
static const char *const alias_sets[][6] = {
    { "pq", "quantum", "mlkem", "kyber", NULL },
    { "kem", "encapsul", "mlkem", NULL },
    { "mmr", "mountain", NULL },
    { "shell", "terminal", NULL },
    { "utxo", "unspent", "coin", "spend", NULL },
    { "output", "txout", "tx_out", "coin", NULL },
    { "disconnect", "undo", NULL },
    { "difficulty", "pow", NULL },
    { "final", "locktime", NULL },
    { "stop", "lock", NULL },
    { "folder", "dir", "datadir", "directory", NULL },
    { "avoid", "guard", NULL },
    { "machine", "node", "host", NULL },
    { "compile", "compil", "recompile", "recompil", NULL },
    { "resolve", "resolv", NULL },
    { "reuse", "reus", NULL },
    { "share", "shar", NULL },
    { "clash", "conflict", NULL },
    { "startup", "start", NULL },
    { "proof", "prove", "prover", NULL },
    { "post", "gossip", NULL },
};

/* An abbreviation for a phrase. When every word of the phrase is in the
 * query, the abbreviation is an alternate for each of those words. */
static const struct { const char *abbr; const char *words[4]; } alias_phrases[] = {
    { "mmr", { "merkle", "mountain", "range", NULL } },
    { "psk", { "pre", "shar", "key", NULL } },
    { "kem", { "key", "encapsul", NULL } },
    { "pq",  { "post", "quantum", NULL } },
};

static bool has_stem(char stems[][CI_CAPABILITY_TERM_MAX], int n,
                     const char *w)
{
    for (int i = 0; i < n; i++)
        if (strcmp(stems[i], w) == 0) return true;
    return false;
}

static int add_alt(char stems[][CI_CAPABILITY_TERM_MAX], unsigned char *grp,
                   int n, const char *w, int term)
{
    if (n >= CI_CAP_STEM_CAP || has_stem(stems, n, w)) return n;
    snprintf(stems[n], CI_CAPABILITY_TERM_MAX, "%s", w);
    grp[n] = (unsigned char)term;
    return n + 1;
}

static int expand_sets(char stems[][CI_CAPABILITY_TERM_MAX],
                       unsigned char *grp, int n, int nbase)
{
    for (int t = 0; t < nbase; t++) {
        for (size_t s = 0; s < sizeof(alias_sets) / sizeof(alias_sets[0]); s++) {
            bool in = false;
            for (int m = 0; alias_sets[s][m]; m++)
                if (strcmp(alias_sets[s][m], stems[t]) == 0) in = true;
            for (int m = 0; in && alias_sets[s][m]; m++)
                n = add_alt(stems, grp, n, alias_sets[s][m], t);
        }
    }
    return n;
}

static int expand_phrases(char stems[][CI_CAPABILITY_TERM_MAX],
                          unsigned char *grp, int n, int nbase)
{
    for (size_t p = 0; p < sizeof(alias_phrases) / sizeof(alias_phrases[0]); p++) {
        int at[4];
        int w = 0;
        for (; alias_phrases[p].words[w]; w++) {
            at[w] = -1;
            for (int t = 0; t < nbase; t++)
                if (strcmp(stems[t], alias_phrases[p].words[w]) == 0) at[w] = t;
            if (at[w] < 0) break;
        }
        if (alias_phrases[p].words[w]) continue;   /* a word is missing */
        for (int k = 0; k < w; k++)
            n = add_alt(stems, grp, n, alias_phrases[p].abbr, at[k]);
    }
    return n;
}

int ci_cap_alias_expand(const char base[][CI_CAPABILITY_TERM_MAX], int nbase,
                        char stems[][CI_CAPABILITY_TERM_MAX],
                        unsigned char *grp)
{
    for (int t = 0; t < nbase; t++) {
        snprintf(stems[t], CI_CAPABILITY_TERM_MAX, "%s", base[t]);
        grp[t] = (unsigned char)t;
    }
    int n = expand_phrases(stems, grp, nbase, nbase);
    return expand_sets(stems, grp, n, nbase);
}


/* Deterministic comparison and reciprocal rank fusion for capabilities. */
bool ci_cap_basename_eq(const char *path, const char *stem)
{
    if (!path || !stem || !stem[0]) return false;
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    size_t n = strlen(stem);
    if (strncmp(base, stem, n) != 0) return false;
    return base[n] == '.' || base[n] == '\0';
}

static bool cap_is_c_file(const char *path)
{
    size_t n = path ? strlen(path) : 0;
    return n >= 2 && path[n - 2] == '.' && path[n - 1] == 'c';
}

static int cap_named_cmp(const struct ci_capability *p,
                         const struct ci_capability *k, const char *rare)
{
    bool pn = rare && ci_cap_basename_eq(p->header, rare);
    bool kn = rare && ci_cap_basename_eq(k->header, rare);
    if (pn != kn) return pn ? -1 : 1;
    if (!pn) return 0;
    bool pc = cap_is_c_file(p->header), kc = cap_is_c_file(k->header);
    if (pc != kc) return pc ? -1 : 1;
    return 0;
}

static int cap_order_base(const struct ci_capability *p,
                          const struct ci_capability *k, const char *rare)
{
    int named = cap_named_cmp(p, k, rare);
    if (named) return named;
    if (p->terms_matched != k->terms_matched)
        return p->terms_matched > k->terms_matched ? -1 : 1;
    if (p->whole_cover != k->whole_cover) return p->whole_cover ? -1 : 1;
    int ps = p->file_stem_terms >= 2 ? p->file_stem_terms : 0;
    int ks = k->file_stem_terms >= 2 ? k->file_stem_terms : 0;
    if (ps != ks) return ps > ks ? -1 : 1;
    if (p->used_by_files != k->used_by_files)
        return p->used_by_files > k->used_by_files ? -1 : 1;
    if (p->base_score != k->base_score)
        return p->base_score > k->base_score ? -1 : 1;
    return strcmp(p->header, k->header);
}

static int cap_score_path(const struct ci_capability *p,
                          const struct ci_capability *k)
{
    if (p->score != k->score) return p->score > k->score ? -1 : 1;
    return strcmp(p->header, k->header);
}

static int cap_order_specific(const struct ci_capability *p,
                              const struct ci_capability *k, const char *rare)
{
    int named = cap_named_cmp(p, k, rare);
    if (named) return named;
    if (p->idf_where != k->idf_where)
        return p->idf_where > k->idf_where ? -1 : 1;
    if (p->used_by_files != k->used_by_files)
        return p->used_by_files > k->used_by_files ? -1 : 1;
    if (p->whole_cover != k->whole_cover) return p->whole_cover ? -1 : 1;
    if (p->file_stem_terms != k->file_stem_terms)
        return p->file_stem_terms > k->file_stem_terms ? -1 : 1;
    if (p->terms_matched != k->terms_matched)
        return p->terms_matched > k->terms_matched ? -1 : 1;
    if (p->idf_terms != k->idf_terms)
        return p->idf_terms > k->idf_terms ? -1 : 1;
    return cap_score_path(p, k);
}

static int cap_order_source(const struct ci_capability *p,
                            const struct ci_capability *k, const char *rare)
{
    int named = cap_named_cmp(p, k, rare);
    if (named) return named;
    bool pd = strcmp(p->group, "docs") == 0;
    bool kd = strcmp(k->group, "docs") == 0;
    if (pd != kd) return pd ? 1 : -1;
    /* Complete path and purpose evidence beats a partial filename. */
    if (p->whole_cover != k->whole_cover) return p->whole_cover ? -1 : 1;
    if (p->file_stem_terms != k->file_stem_terms)
        return p->file_stem_terms > k->file_stem_terms ? -1 : 1;
    if (p->idf_where != k->idf_where)
        return p->idf_where > k->idf_where ? -1 : 1;
    if (p->used_by_files != k->used_by_files)
        return p->used_by_files > k->used_by_files ? -1 : 1;
    if (p->terms_matched != k->terms_matched)
        return p->terms_matched > k->terms_matched ? -1 : 1;
    return cap_score_path(p, k);
}

enum { CI_RANK_BASE, CI_RANK_SPECIFIC, CI_RANK_SOURCE, CI_RANK_KINDS };

/* An exact basename may lead the relaxed results only after all complete
 * matches. Keep unrelated candidates in their ordinary evidence order. */
static void cap_defer_partial_names(const struct ci_capability *pool, int *order,
                                    int n, const char *rare, int terms)
{
    int last = n - 1;
    while (last >= 0 && pool[order[last]].terms_matched < terms) last--;
    for (int i = last - 1; i >= 0; i--) {
        int idx = order[i];
        if (pool[idx].terms_matched == terms ||
            !ci_cap_basename_eq(pool[idx].header, rare)) continue;
        memmove(order + i, order + i + 1, (size_t)(last - i) * sizeof(*order));
        order[last--] = idx;
    }
}

static void cap_rank_fill(struct ci_capability *pool, int n, const char *rare,
                          int terms, int kind, int *ranks)
{
    int order[CI_CAP_RANK_POOL];
    for (int i = 0; i < n; i++) order[i] = i;
    for (int i = 1; i < n; i++) {
        int key = order[i];
        int j = i - 1;
        while (j >= 0) {
            int prev = order[j];
            int cmp = kind == CI_RANK_BASE
                ? cap_order_base(&pool[prev], &pool[key], rare)
                : kind == CI_RANK_SPECIFIC
                    ? cap_order_specific(&pool[prev], &pool[key], rare)
                    : cap_order_source(&pool[prev], &pool[key], rare);
            if (cmp <= 0) break;
            order[j + 1] = prev;
            j--;
        }
        order[j + 1] = key;
    }
    if (rare) cap_defer_partial_names(pool, order, n, rare, terms);
    for (int i = 0; i < n; i++) ranks[order[i]] = i;
}

static uint32_t cap_fusion(const int *ranks)
{
    uint32_t score = 0;
    for (int i = 0; i < CI_RANK_KINDS; i++)
        score += 1000000u / (uint32_t)(ranks[i] + 60);
    return score;
}

bool ci_cap_rerank(struct ci_capability *pool, int pool_n, const char *rare,
                   int base_terms)
{
    if (base_terms == 1) {
        for (int i = 1; i < pool_n; i++) {
            struct ci_capability key = pool[i];
            int j = i - 1;
            while (j >= 0 && cap_order_base(&pool[j], &key, rare) > 0) {
                pool[j + 1] = pool[j];
                j--;
            }
            pool[j + 1] = key;
        }
        return true;
    }
    int ranks[CI_RANK_KINDS][CI_CAP_RANK_POOL];
    for (int kind = 0; kind < CI_RANK_KINDS; kind++)
        cap_rank_fill(pool, pool_n, rare, base_terms, kind, ranks[kind]);
    for (int i = 1; i < pool_n; i++) {
        struct ci_capability key = pool[i];
        int keys[CI_RANK_KINDS];
        for (int kind = 0; kind < CI_RANK_KINDS; kind++)
            keys[kind] = ranks[kind][i];
        uint32_t score = cap_fusion(keys);
        int j = i - 1;
        while (j >= 0) {
            int prev_ranks[CI_RANK_KINDS];
            for (int kind = 0; kind < CI_RANK_KINDS; kind++)
                prev_ranks[kind] = ranks[kind][j];
            uint32_t prev = cap_fusion(prev_ranks);
            if (prev > score ||
                (prev == score && strcmp(pool[j].header, key.header) < 0))
                break;
            pool[j + 1] = pool[j];
            for (int kind = 0; kind < CI_RANK_KINDS; kind++)
                ranks[kind][j + 1] = ranks[kind][j];
            j--;
        }
        pool[j + 1] = key;
        for (int kind = 0; kind < CI_RANK_KINDS; kind++)
            ranks[kind][j + 1] = keys[kind];
    }
    return true;
}
