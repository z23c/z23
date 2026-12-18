/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: ship.sh's rollback gate as one native decision, for the real run
 *          and its dry-run preview on both legs. */
#ifndef Z23_DEV_SHIP_SCHEMA_GATE_H
#define Z23_DEV_SHIP_SCHEMA_GATE_H

#include <stdbool.h>
#include <stddef.h>

#define SHIP_SCHEMA_GATE_FILES 8192u
#define SHIP_SCHEMA_GATE_GIT_OUT (256u * 1024u)

/* The gate's exit codes: the rule's verdict first (zcl_ship_schema_decide),
 * then what left nothing to decide from. A caller maps each to its own
 * words; anything else is cannot-compare. */
enum ship_schema_gate_exit {
    SHIP_SCHEMA_GATE_NONE = 0,          /* no change: rollback stays armed */
    SHIP_SCHEMA_GATE_REFUSE = 1,        /* changed, one-way not accepted */
    SHIP_SCHEMA_GATE_FORWARD_ONLY = 2,  /* changed and accepted */
    SHIP_SCHEMA_GATE_NOT_A_COMMIT = 3,  /* prior is not a 40-hex id */
    SHIP_SCHEMA_GATE_UNAVAILABLE = 4,   /* prior is not a commit in the repo */
    SHIP_SCHEMA_GATE_CANNOT_COMPARE = 5, /* candidate unknown, or git failed */
    SHIP_SCHEMA_GATE_USAGE = 64,
};

struct ship_schema_gate_result {
    int exit_code;
    char files[SHIP_SCHEMA_GATE_FILES]; /* newline list, sorted, each once */
    size_t count;
};

/* A full lowercase 40-hex object id: what ship.sh reads from the running
 * node's environment or resolves from HEAD, never an abbreviation. */
bool ship_schema_gate_is_hex_id(const char *s);

/* Runs `git -C repo argv...` with no shell, stdout into out (NUL-terminated,
 * at most cap-1 bytes) and stderr discarded. The exit code; -1 when git
 * could not be run or did not exit; -2 when the output did not fit. */
int ship_schema_gate_run(char *out, size_t cap, const char *repo,
                         char *const argv[]);

/* The decision for `repo` between `prior` and `candidate`: what changed in
 * persistent-schema code (files, count) and the verdict (exit_code). */
int ship_schema_gate_decide(const char *repo, const char *prior,
                            const char *candidate, bool accept,
                            struct ship_schema_gate_result *r);

/* The verdict's name on the wire. */
const char *ship_schema_gate_name(int exit_code);

#endif /* Z23_DEV_SHIP_SCHEMA_GATE_H */
