/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Shared verdict builders for the contributor stats proof. */
#ifndef ZCL_CONTRIB_STATS_FIX_H
#define ZCL_CONTRIB_STATS_FIX_H

#include "command/native_contrib_stats.h"

#include <stdbool.h>
#include <stddef.h>

struct t_ev {
    char keyc;
    const char *handle, *card, *area, *status, *driver;
    unsigned sha;
    long long at, turn, assertions, defects, repros;
    int attempt, warnings, warn_on, upper_key;
};

extern char csf_text[16384];

bool t_json(char *dst, size_t cap, const struct t_ev *ev);
bool t_git(char *dst, size_t cap, const struct t_ev *ev, int note);
bool t_add(char *dst, size_t cap, const char *text);
bool t_is_key(const char *text, char c);
struct t_ev t_ev(char keyc, const char *handle, const char *area, unsigned sha,
                 long long at, int attempt, long long turn);
struct zcl_contrib_stats_ledger *t_ledger(void);
const struct zcl_contrib_stats_row *t_row(const struct zcl_contrib_stats_ledger *ledger,
                                          char keyc);
bool t_eq_id(const struct zcl_contrib_stats_row *a, const struct zcl_contrib_stats_row *b);
bool t_eq_num(const struct zcl_contrib_stats_row *a, const struct zcl_contrib_stats_row *b);
bool t_many(struct zcl_contrib_stats_ledger *ledger, char keyc, int n, int firsts,
            int areas, unsigned sha0);
bool t_one(char keyc, const char *handle, unsigned sha, long long turn, int attempt,
           long long assertions);
bool t_ada(const struct zcl_contrib_stats_row *row);

#endif
