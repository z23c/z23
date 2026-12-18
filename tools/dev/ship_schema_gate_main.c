/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: build/bin/z23-ship-gate: ship.sh's rollback gate as one native
 *          decision, for the real run and its dry-run preview on both legs.
 *
 *   z23-ship-gate schema --repo DIR --prior SHA --candidate SHA
 *                  [--accept-one-way VALUE] [--json]
 *
 * Compares `candidate` to `prior` in DIR by the one persistent-schema rule
 * (tools/command/ship_schema_rule.h) and exits with the decision: 0 no
 * change, rollback armed; 1 changed and not accepted, refuse; 2 changed and
 * accepted, forward-only; 3 prior is not a 40-hex id; 4 prior is not a
 * commit in DIR; 5 the candidate is unknown or git failed, nothing to
 * decide from; 64 usage. The changed files, one per line, go to stdout
 * (--json: the decision as one object). stderr is the caller's. */
#define _POSIX_C_SOURCE 200809L
#include "ship_schema_gate.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(FILE *out)
{
    fprintf(out,
            "usage: z23-ship-gate schema --repo DIR --prior SHA --candidate SHA"
            " [--accept-one-way VALUE] [--json]\n"
            "  Compare persistent schemas to check whether rollback is available.\n"
            "  --accept-one-way VALUE: pass ZCL_SHIP_ACCEPT_ONE_WAY_SCHEMA;"
            " only 1 accepts a schema change without rollback.\n"
            "  exit: 0 rollback available, 1 schema change refused,"
            " 2 accepted without rollback,\n"
            "        3 prior must be a full lowercase 40-hex commit id,"
            " 4 prior commit not found in repo, 5 comparison failed.\n"
            "  For exit 4 or 5, check --repo and that both commits are available.\n");
}

/* A file name as git wrote it, as a JSON string. */
static void print_json_string(const char *s, size_t n)
{
    putchar('"');
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\')
            printf("\\%c", c);
        else if (c < 0x20)
            printf("\\u%04x", c);
        else
            putchar(c);
    }
    putchar('"');
}

static void print_json(const struct ship_schema_gate_result *r)
{
    printf("{\"schema\":\"zcl.ship_schema_gate.v1\",\"verdict\":\"%s\","
           "\"exit\":%d,\"count\":%zu,\"files\":[",
           ship_schema_gate_name(r->exit_code), r->exit_code, r->count);
    for (const char *c = r->files; *c;) {
        const char *e = strchr(c, '\n');
        if (c != r->files)
            putchar(',');
        print_json_string(c, (size_t)(e - c));
        c = e + 1;
    }
    puts("]}");
}

struct gate_options {
    const char *repo, *prior, *candidate;
    bool accept, json;
};

/* The option at argv[i]: how many argv entries it takes (1, or 2 with its
 * value), or 0 when it is not one of the contract's. */
static int parse_option(char **argv, int i, int argc, struct gate_options *o)
{
    const char *a = argv[i];
    if (strcmp(a, "--json") == 0) {
        o->json = true;
        return 1;
    }
    if (i + 1 >= argc)
        return 0;
    if (strcmp(a, "--repo") == 0)
        o->repo = argv[i + 1];
    else if (strcmp(a, "--prior") == 0)
        o->prior = argv[i + 1];
    else if (strcmp(a, "--candidate") == 0)
        o->candidate = argv[i + 1];
    else if (strcmp(a, "--accept-one-way") == 0)
        /* The raw ZCL_SHIP_ACCEPT_ONE_WAY_SCHEMA value: exactly "1"
         * accepts, as ship.sh's own decision always read it. */
        o->accept = strcmp(argv[i + 1], "1") == 0;
    else
        return 0;
    return 2;
}

int main(int argc, char **argv)
{
    struct gate_options o = {0};
    bool schema = false;
    for (int i = 1; i < argc; i++) {
        int taken;
        if (strcmp(argv[i], "schema") == 0 && !schema) {
            schema = true;
            taken = 1;
        } else {
            taken = parse_option(argv, i, argc, &o);
        }
        if (!taken) {
            usage(stderr);
            return SHIP_SCHEMA_GATE_USAGE;
        }
        i += taken - 1;
    }
    if (!schema || !o.repo || !o.prior || !o.candidate) {
        usage(stderr);
        return SHIP_SCHEMA_GATE_USAGE;
    }
    struct ship_schema_gate_result *r = calloc(1, sizeof(*r)); // raw-alloc-ok:standalone-gate
    if (!r)
        return SHIP_SCHEMA_GATE_CANNOT_COMPARE;
    int code = ship_schema_gate_decide(o.repo, o.prior, o.candidate, o.accept, r);
    if (o.json)
        print_json(r);
    else
        fputs(r->files, stdout);
    free(r);
    return code;
}
