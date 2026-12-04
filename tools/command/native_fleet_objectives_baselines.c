/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Producers for the shrink-only lint baselines that the brief leaf
 *          turns into one-row work cards (baseline_hardening_banned_str).
 *
 * WHAT IT MEASURES. The sum of the COUNT column over the `banned-str` rows of
 * tools/lint/hardening_ratchet_baseline.txt as origin/main holds it (the
 * working tree under options->repo only when origin/main does not resolve). The
 * gate (check-hardening-ratchet) only lets those counts shrink, so the sum is
 * the number of banned string calls still owed a bounded form. A row the gate
 * would refuse is unmeasured with the reason, never a guessed zero. */

#include "native_fleet_objectives.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BASE_HARDENING_PATH "tools/lint/hardening_ratchet_baseline.txt"
#define BASE_RULE "banned-str "
#define BASE_LINE_MAX 1024
#define BASE_COUNT_MAX 100000

/* The COUNT of a `banned-str PATH COUNT` line: -1 when the line is another
 * rule, a comment or blank, -2 when it is a banned-str row without a sane
 * count. */
static int64_t base_banned_count(const char *line)
{
    const char *sp;
    char *end = NULL;
    long n;
    if (strncmp(line, BASE_RULE, strlen(BASE_RULE)) != 0)
        return -1;
    sp = strrchr(line, ' ');
    if (!sp || sp == line + strlen(BASE_RULE) - 1)
        return -2;
    n = strtol(sp + 1, &end, 10);
    if (end == sp + 1 || (*end != '\n' && *end != '\0'))
        return -2;
    return (n >= 0 && n <= BASE_COUNT_MAX) ? n : -2;
}

/* The count sum of the stream, -1 when it cannot be read, -2 when a banned-str
 * row is malformed (or longer than the line buffer). */
static int64_t base_banned_sum(FILE *fp)
{
    char line[BASE_LINE_MAX];
    int64_t sum = 0;
    while (sum >= 0 && fgets(line, sizeof(line), fp)) {
        bool whole = strchr(line, '\n') != NULL || feof(fp);
        int64_t n = whole ? base_banned_count(line)
                          : (strncmp(line, BASE_RULE, strlen(BASE_RULE)) == 0
                                 ? -2
                                 : -1);
        if (n == -2)
            sum = -2;
        else if (n >= 0)
            sum += n;
        while (!whole && fgets(line, sizeof(line), fp))
            whole = strchr(line, '\n') != NULL;
    }
    if (ferror(fp))
        sum = -1;
    return sum;
}

/* The hardening ratchet's banned-str sum, read from origin/main; the working
 * tree answers only when origin/main does not resolve (see read.c). */
struct zcl_objective_value zcl_objectives_baseline_hardening_banned_str(
    const struct zcl_objectives_options *options)
{
    const char *repo = options && options->repo ? options->repo : ".";
    if (options && options->checkout_revision)
        return zcl_objectives_count_revision(
            repo, options->checkout_revision, BASE_HARDENING_PATH,
            base_banned_sum, "row in " BASE_HARDENING_PATH "; check row format and file access");
    return zcl_objectives_count_checkout(repo, BASE_HARDENING_PATH,
        base_banned_sum, "row in " BASE_HARDENING_PATH "; check row format and file access");
}
