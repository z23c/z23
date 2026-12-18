/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Reading the gate, and judging the unit by what it said. See
 * engine/engine_verdict.h for the law and for the four ways a unit looks
 * green without being green.
 *
 * The reader takes the LAST verdict line in the log, not the first. A gate
 * run can legitimately print more than one (a rebuild that runs a sub-suite,
 * a retry), and the last one is the one that describes the run that finished.
 */

#include "engine/engine_verdict.h"

#include "base/log_macros.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

const char *engine_verdict_name(enum engine_verdict v)
{
    switch (v) {
    case ENGINE_VERDICT_PASS:       return "PASS";
    case ENGINE_VERDICT_FAIL:       return "FAIL";
    case ENGINE_VERDICT_HOLLOW:     return "FAIL(HOLLOW)";
    case ENGINE_VERDICT_NO_CHANGE:  return "FAIL(NO-CHANGE)";
    case ENGINE_VERDICT_TIMEOUT:    return "TIMEOUT";
    case ENGINE_VERDICT_REFUSED:    return "REFUSED";
    case ENGINE_VERDICT_UNVERIFIED: return "UNVERIFIED";
    case ENGINE_VERDICT_REPORTED:   return "REPORTED";
    case ENGINE_VERDICT_REPORT_EDITED: return "FAIL(REPORT-EDITED)";
    }
    return "UNKNOWN";
}

bool engine_verdict_is_pass(enum engine_verdict v)
{
    return v == ENGINE_VERDICT_PASS;
}

bool engine_verdict_is_terminal(enum engine_verdict v)
{
    return v == ENGINE_VERDICT_PASS || v == ENGINE_VERDICT_REPORTED;
}

/* Read `key=<number>` out of one line. Absent leaves *out untouched. */
static const char *verdict_token(const char *line, const char *key)
{
    const char *at = line;
    while ((at = strstr(at, key)) != NULL) {
        if (at > line && at[-1] == ' ')
            return at + strlen(key);
        at++;
    }
    return NULL;
}

static bool verdict_field_end(char c)
{
    return c == ' ' || c == '\r' || c == '\0';
}

static bool parse_verdict_field(const char *line, const char *key, long *out)
{
    const char *start = line;
    while ((start = verdict_token(start, key)) != NULL) {
        if (*start < '0' || *start > '9')
            return false;
        errno = 0;
        char *end;
        long value = strtol(start, &end, 10);
        if (errno == ERANGE || end == start || !verdict_field_end(*end))
            return false;
        *out = value;
        start = end;
    }
    return true;
}

static bool verdict_cached(const char *line)
{
    const char *at = line;
    while ((at = verdict_token(at, "mode=cached")) != NULL) {
        if (verdict_field_end(*at))
            return true;
    }
    return false;
}

static void keep_verdict_line(const char *line, size_t n, char *keep, size_t cap)
{
    if (n < 13 || memcmp(line, "SUITE VERDICT", 13) != 0)
        return;
    if (n != 13 && line[13] != ' ')
        return;
    keep[0] = '\0';
    if (n >= cap || memchr(line, '\0', n) != NULL)
        return;
    memcpy(keep, line, n);
    keep[n] = '\0';
}

static bool parse_verdict_line(const char *line, struct engine_gate_reading *out)
{
    out->cached_mode = verdict_cached(line);
    return parse_verdict_field(line, "groups_total=", &out->groups_total) &&
        parse_verdict_field(line, "groups_ran=", &out->groups_ran) &&
        parse_verdict_field(line, "groups_cached=", &out->groups_cached) &&
        parse_verdict_field(line, "groups_failed=", &out->groups_failed) &&
        parse_verdict_field(line, "self_skips=", &out->self_skips) &&
        parse_verdict_field(line, "env_unobserved=", &out->env_unobserved);
}

/* Is `hay[0..n)` a whole-token occurrence of `needle` that is NOT immediately
 * followed by the (CACHED) qualifier? The qualifier is the whole reason this
 * is not a substring search: "ALL TESTS PASSED (CACHED)" contains "ALL TESTS
 * PASSED", and a grep for the token matches a run that executed nothing. */
static bool has_cold_pass_token(const char *hay, size_t n)
{
    static const char tok[] = "ALL TESTS PASSED";
    const size_t tl = sizeof(tok) - 1;
    for (size_t i = 0; i + tl <= n; i++) {
        if (memcmp(hay + i, tok, tl) != 0)
            continue;
        const char *rest = hay + i + tl;
        const size_t left = n - i - tl;
        if (left >= 9 && memcmp(rest, " (CACHED)", 9) == 0)
            continue;
        return true;
    }
    return false;
}

static bool contains(const char *hay, size_t n, const char *needle)
{
    const size_t nl = strlen(needle);
    if (nl > n)
        return false;
    for (size_t i = 0; i + nl <= n; i++) {
        if (memcmp(hay + i, needle, nl) == 0)
            return true;
    }
    return false;
}

bool engine_gate_read(const char *log, size_t len,
                      struct engine_gate_reading *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!log)
        LOG_FAIL("engine", "cannot read check results because no log was supplied; provide the check output and try again");

    /* Walk every line; keep the last SUITE VERDICT. The line is bounded, so a
     * pathological log cannot make this allocate. */
    const char *cur = log;
    const char *end = log + len;
    char keep[512];
    keep[0] = '\0';
    while (cur < end) {
        const char *nl = memchr(cur, '\n', (size_t)(end - cur));
        const char *line_end = nl ? nl : end;
        const size_t n = (size_t)(line_end - cur);
        keep_verdict_line(cur, n, keep, sizeof(keep));
        cur = nl ? nl + 1 : end;
    }

    if (keep[0]) {
        out->saw_verdict_line = parse_verdict_line(keep, out);
    }
    out->saw_pass_token = has_cold_pass_token(log, len);
    out->saw_fail_token = contains(log, len, "SOME TESTS FAILED");
    out->env_epoch_race =
        contains(log, len, "compiler/toolchain changed during build");
    return true;
}

enum engine_verdict engine_verdict_of(const struct engine_gate_reading *gate,
                                      size_t files_changed,
                                      bool timed_out,
                                      bool have_group)
{
    /* Order matters, and this order is the argument of the whole module.
     *
     * The timeout is first because a unit cut off mid-thought has an
     * unknowable relationship to whatever the gate then said — the gate might
     * have run against half a change. Reporting that as PASS or as FAIL both
     * throw away the fact an operator needs. */
    if (timed_out)
        return ENGINE_VERDICT_TIMEOUT;

    /* Second: nothing changed. This is checked BEFORE the gate is consulted,
     * on purpose. When the diff is empty the gate is measuring the tree as it
     * was before the unit ran, so a green gate is evidence about the baseline
     * and says nothing whatever about the unit. An engine that reports success
     * having written nothing is the single most common failure this harness
     * exists to catch, and it is a FAILURE. */
    if (files_changed == 0)
        return ENGINE_VERDICT_NO_CHANGE;

    /* A unit dispatched without a group proved nothing. It is not a pass. */
    if (!have_group)
        return ENGINE_VERDICT_UNVERIFIED;

    if (!gate || !gate->saw_verdict_line)
        return ENGINE_VERDICT_REFUSED;

    /* The hollow green: a selector that matched nothing, or a run served
     * entirely from cache. Both print a zero and exit 0. */
    if (gate->groups_ran <= 0)
        return ENGINE_VERDICT_HOLLOW;
    if (gate->cached_mode && gate->groups_cached >= gate->groups_ran)
        return ENGINE_VERDICT_HOLLOW;

    if (gate->groups_failed != 0 || gate->saw_fail_token)
        return ENGINE_VERDICT_FAIL;

    /* Fail-closed tail: a run that neither failed nor printed the cold pass
     * token is not a pass. Silence is not consent. */
    if (!gate->saw_pass_token)
        return ENGINE_VERDICT_REFUSED;
    return ENGINE_VERDICT_PASS;
}

enum engine_verdict engine_verdict_of_effect(enum engine_prompt_effect effect,
                                             const struct engine_gate_reading *gate,
                                             size_t files_changed,
                                             bool timed_out,
                                             bool have_group)
{
    if (effect != ENGINE_PROMPT_EFFECT_REPORT)
        return engine_verdict_of(gate, files_changed, timed_out, have_group);
    if (timed_out)
        return ENGINE_VERDICT_TIMEOUT;
    if (files_changed > 0)
        return ENGINE_VERDICT_REPORT_EDITED;
    return ENGINE_VERDICT_REPORTED;
}
