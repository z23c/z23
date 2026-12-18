/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared precheck options and the gate runner interface. */
#ifndef LINTC_PRECHECK_RUN_H
#define LINTC_PRECHECK_RUN_H

#include "lintc.h"

enum { PC_MAX_GATES = 512, PC_MAX_JOBS = 32, PC_DEFAULT_JOBS = 8,
       PC_LIST = 4096, PC_LINE = 201 };

struct pc_opts {
    const char *base;
    int jobs;
    bool json;
    bool soft;                    /* --skip-if-no-base */
    bool have_list;
    bool have_skip;
    bool skip_heavy;
    char list[PC_LIST];
    char skip_list[PC_LIST];
    const char *changed;          /* --changed-files, current tree only */
    size_t n_sel;
    size_t sel[PC_MAX_GATES];
    bool skipped[PC_MAX_GATES];   /* by selected index */
    char diff[8192];
    int diff_ok;
};

/* What the lane runs printed: the first non-empty line, and whether any line
 * says the tree lacks a build the gate needs. */
struct pc_cap {
    char line[PC_MAX_GATES][PC_LINE];
    bool unbuilt[PC_MAX_GATES];
};

enum pc_phase { PC_BOTH, PC_BASE, PC_LANE };

int precheck_run_gates(const struct lint_gate *tab, const struct pc_opts *o,
                       int *rc, struct pc_cap *c, enum pc_phase phase);
#endif
