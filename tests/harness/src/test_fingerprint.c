/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_fingerprint: the contract behavioral fingerprinting must hold.
 *
 *   1. REPRODUCIBLE: the same function fingerprints to the same value twice
 *      and under different compiler optimisation.
 *   2. DISCRIMINATING: two different functions of the same shape do not
 *      collide (the false-positive direction).
 *   3. FAIL-CLOSED: an impure function is refused as a candidate, with a
 *      named reason.
 *   4. SENSITIVE: a one-character behavior change moves the fingerprint.
 *   5. FILE-LOCAL REACH WITHOUT LOSING PURITY: a probe reaches `static`
 *      functions by compiling against the defining unit. A pure `static` is
 *      a candidate routed through its own .c; a `static` touching its unit's
 *      file-scope state is refused by the same named reason as an externally
 *      linkable one.
 *
 * The candidate-selection half runs the real scanner over a small fixture
 * tree in the group's temp directory.
 */

#include "test/test_core.h"

#include "fingerprint/fingerprint.h"
#include "fingerprint/fp_runtime.h"
#include <errno.h>
#include <limits.h>
#if defined(__linux__)
#define main fx_scanner_fixture_main
#include "../../../tools/fingerprint_scan.c"
#undef main
#endif
#if defined(__linux__)
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/* ── fixtures for the fingerprint half ───────────────────────────────────
 * Two spellings of ONE behavior at different optimisation levels, plus a
 * changed version and an unrelated one, written differently so a match is a
 * behavioral claim, not a textual one. */

#if defined(__clang__)
#define FX_OPT_O0 __attribute__((optnone))
#define FX_OPT_O2
#elif defined(__GNUC__)
#define FX_OPT_O0 __attribute__((optimize("O0")))
#define FX_OPT_O2 __attribute__((optimize("O2")))
#else
#define FX_OPT_O0
#define FX_OPT_O2
#endif

FX_OPT_O0
static uint32_t fx_rot_o0(uint32_t x, unsigned n)
{
    unsigned k = n & 31u;
    uint32_t hi;
    uint32_t lo;
    if (k == 0u)
        return x;
    hi = x << k;
    lo = x >> (32u - k);
    return hi | lo;
}

/* Same behavior, different text, and compiled at a different level. */
FX_OPT_O2
static uint32_t fx_rot_o2(uint32_t x, unsigned n)
{
    uint32_t v = x;
    unsigned i;
    for (i = 0; i < (n & 31u); i++)
        v = (v << 1) | (v >> 31);
    return v;
}

/* One character different: rotates by n+1. */
static uint32_t fx_rot_changed(uint32_t x, unsigned n)
{
    unsigned k = (n + 1u) & 31u;
    if (k == 0u)
        return x;
    return (x << k) | (x >> (32u - k));
}

/* Same shape, unrelated behavior. */
static uint32_t fx_unrelated(uint32_t x, unsigned n)
{
    return x ^ (uint32_t)n;
}

#undef FX_OPT_O0
#undef FX_OPT_O2

typedef uint32_t (*fx_fn)(uint32_t, unsigned);

/* The same corpus discipline the generated probes use: every parameter slot
 * gets its own generator seeded from the SHAPE, never from the function. */
static void fx_fingerprint(fx_fn f, uint64_t shape, uint64_t *h1, uint64_t *h2)
{
    struct fp_acc acc;
    uint32_t k;
    fp_acc_init(&acc, shape);
    for (k = 0; k < FP_ITERATIONS; k++) {
        struct fp_rng r0;
        struct fp_rng r1;
        uint32_t a0;
        unsigned a1;
        fp_rng_seed(&r0, shape ^ 0ull, k, 0ull);
        fp_rng_seed(&r1, shape ^ 0xA24BAED4963EE407ull, k, 0ull);
        a0 = (uint32_t)fp_rng_scalar(&r0, (unsigned)sizeof a0, k, 0u);
        a1 = (unsigned)fp_rng_scalar(&r1, (unsigned)sizeof a1, k, 1u);
        fp_acc_u64(&acc, 0u, (uint64_t)f(a0, a1));
    }
    *h1 = acc.h1;
    *h2 = acc.h2;
}

/* ── fixture tree for the candidate-selection half ───────────────────── */

static bool fx_write(const char *dir, const char *name, const char *body)
{
    char path[PATH_MAX];
    FILE *fh;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    fh = fopen(path, "w");
    if (fh == NULL)
        return false;
    fputs(body, fh);
    return fclose(fh) == 0;
}

static const char *const k_fixture_h =
    "#ifndef FX_H\n#define FX_H\n"
    "#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n"
    "uint32_t fx_pure_double(uint32_t v);\n"
    "uint32_t fx_reads_global(uint32_t v);\n"
    "uint32_t fx_allocates(uint32_t v);\n"
    "uint32_t fx_has_static(uint32_t v);\n"
    "int fx_variadic(const char *fmt, ...);\n"
    "uint32_t fx_calls_pure(uint32_t v);\n"
    "#endif\n";

static const char *const k_fixture_c =
    "#include \"fx.h\"\n"
    "#include <stdlib.h>\n"
    "unsigned g_fx_counter;\n"
    "uint32_t fx_pure_double(uint32_t v) { return v * 2u; }\n"
    "uint32_t fx_calls_pure(uint32_t v) { return fx_pure_double(v) + 1u; }\n"
    "uint32_t fx_reads_global(uint32_t v) { return v + g_fx_counter; }\n"
    "uint32_t fx_allocates(uint32_t v) { void *p = malloc(v); free(p);"
    " return v; }\n"
    "uint32_t fx_has_static(uint32_t v) { static unsigned n; n += v;"
    " return n; }\n"
    "int fx_variadic(const char *fmt, ...) { return (int)fmt[0]; }\n"
    "static uint32_t fx_local_only(uint32_t v) { return v ^ 3u; }\n"
    "uint32_t fx_uses_local(uint32_t v) { return fx_local_only(v); }\n"
    /* File-local and impure, three ways. Reaching a `static` via its
     * defining unit must not buy a pass: the purity judgement and refusal
     * reason match an externally linkable function's. */
    "static uint32_t fx_local_reads_global(uint32_t v)"
    " { return v + g_fx_counter; }\n"
    "uint32_t fx_uses_local_global(uint32_t v)"
    " { return fx_local_reads_global(v); }\n"
    "static uint32_t fx_local_has_static(uint32_t v)"
    " { static unsigned n; n += v; return n; }\n"
    "uint32_t fx_uses_local_static(uint32_t v)"
    " { return fx_local_has_static(v); }\n"
    "static uint32_t fx_local_allocates(uint32_t v)"
    " { void *p = malloc(v); free(p); return v; }\n"
    "uint32_t fx_uses_local_alloc(uint32_t v)"
    " { return fx_local_allocates(v); }\n";

/* A second unit that owns main(): including it would define main() twice
 * and fail the whole link, so its file-local functions have no route and
 * are refused by name, however pure. */
static const char *const k_fixture_main_c =
    "#include \"fx.h\"\n"
    "static uint32_t fx_unreachable_pure(uint32_t v) { return v * 3u; }\n"
    "int main(void) { return (int)fx_unreachable_pure(1u); }\n";

/* The verdict a named fixture function received, or -1 when the scanner
 * never saw it (derived as fp_index_select does, via the candidate list). */
static bool fx_is_candidate(const struct fp_candidate *c, long n,
                            const char *name)
{
    long i;
    for (i = 0; i < n; i++)
        if (strcmp(c[i].name, name) == 0)
            return true;
    return false;
}

static const struct fp_candidate *fx_find(const struct fp_candidate *c, long n,
                                          const char *name)
{
    long i;
    for (i = 0; i < n; i++)
        if (strcmp(c[i].name, name) == 0)
            return &c[i];
    return NULL;
}

/* REPRODUCIBLE: the same function twice, then the same behavior spelled
 * differently at a different optimisation level. Hands the rotate-by-n
 * reference fingerprint back for the separation checks. */
static int fx_check_reproducible_fingerprints(uint64_t shape, uint64_t *ref1,
                                              uint64_t *ref2)
{
    int failures = 0;
    uint64_t a1 = 0;
    uint64_t a2 = 0;
    uint64_t b1 = 0;
    uint64_t b2 = 0;

    printf("fingerprint reproducible across two computations... ");
    fx_fingerprint(fx_rot_o0, shape, &a1, &a2);
    fx_fingerprint(fx_rot_o0, shape, &b1, &b2);
    if (a1 == b1 && a2 == b2 && (a1 != 0u || a2 != 0u)) {
        printf("OK (%016llx%016llx)\n", (unsigned long long)a1,
               (unsigned long long)a2);
    } else {
        printf("FAIL (%016llx%016llx vs %016llx%016llx)\n",
               (unsigned long long)a1, (unsigned long long)a2,
               (unsigned long long)b1, (unsigned long long)b2);
        failures++;
    }

    printf("fingerprint identical at -O0 and -O2... ");
    fx_fingerprint(fx_rot_o2, shape, &b1, &b2);
    if (a1 == b1 && a2 == b2) {
        printf("OK (%016llx%016llx)\n", (unsigned long long)b1,
               (unsigned long long)b2);
    } else {
        printf("FAIL (O0=%016llx%016llx O2=%016llx%016llx)\n",
               (unsigned long long)a1, (unsigned long long)a2,
               (unsigned long long)b1, (unsigned long long)b2);
        failures++;
    }

    *ref1 = a1;
    *ref2 = a2;
    return failures;
}

/* SENSITIVE and DISCRIMINATING: a one-character change moves the
 * fingerprint, an unrelated function of the same shape does not collide,
 * and the corpus follows the SHAPE, not the function. */
static int fx_check_fingerprint_separation(uint64_t shape, uint64_t ref1,
                                           uint64_t ref2)
{
    int failures = 0;
    uint64_t c1 = 0;
    uint64_t c2 = 0;
    uint64_t d1 = 0;
    uint64_t d2 = 0;

    printf("a deliberate behavior change moves the fingerprint... ");
    fx_fingerprint(fx_rot_changed, shape, &c1, &c2);
    if (c1 != ref1 || c2 != ref2) {
        printf("OK\n");
    } else {
        printf("FAIL (a rotate-by-n+1 fingerprinted the same as rotate-by-n)\n");
        failures++;
    }

    printf("two different functions of one shape do not collide... ");
    fx_fingerprint(fx_unrelated, shape, &d1, &d2);
    if ((d1 != ref1 || d2 != ref2) && (d1 != c1 || d2 != c2)) {
        printf("OK\n");
    } else {
        printf("FAIL (unrelated functions produced an equal fingerprint)\n");
        failures++;
    }

    printf("the corpus is a function of the SHAPE, not of the function... ");
    {
        uint64_t e1 = 0;
        uint64_t e2 = 0;
        /* A different shape reseeds the corpus, so the same function under
         * another shape must not fingerprint the same. */
        fx_fingerprint(fx_rot_o0, shape ^ 1ull, &e1, &e2);
        if (e1 != ref1 || e2 != ref2) {
            printf("OK\n");
        } else {
            printf("FAIL (the shape does not reach the input generator)\n");
            failures++;
        }
    }

    return failures;
}

/* FAIL-CLOSED, the admission half: the pure functions are candidates and
 * the impure ones are refused outright. */
static int fx_check_candidate_admission(const struct fp_candidate *cands,
                                        long n)
{
    int failures = 0;

    printf("a pure function is a candidate... ");
    if (fx_is_candidate(cands, n, "fx_pure_double")) {
        printf("OK\n");
    } else {
        printf("FAIL (fx_pure_double was not selected)\n");
        failures++;
    }

    printf("a pure function calling a pure function is a candidate... ");
    if (fx_is_candidate(cands, n, "fx_calls_pure")) {
        printf("OK\n");
    } else {
        printf("FAIL (fx_calls_pure was not selected)\n");
        failures++;
    }

    printf("an impure function is REFUSED, not fingerprinted... ");
    {
        int bad = 0;
        if (fx_is_candidate(cands, n, "fx_reads_global")) bad++;
        if (fx_is_candidate(cands, n, "fx_allocates")) bad++;
        if (fx_is_candidate(cands, n, "fx_has_static")) bad++;
        if (fx_is_candidate(cands, n, "fx_variadic")) bad++;
        if (bad == 0) {
            printf("OK (global read, allocation, function static and "
                   "variadic all refused)\n");
        } else {
            printf("FAIL (%d impure function(s) were selected)\n", bad);
            failures++;
        }
    }

    return failures;
}

/* FAIL-CLOSED, the accounting half: every refusal above is counted under
 * its specific named reason. */
static int fx_check_refusal_reasons(const size_t *tally)
{
    int failures = 0;

    printf("each refusal names a specific reason... ");
    if (tally[FP_V_IMPURE_GLOBAL] >= 1u &&
        tally[FP_V_UNRESOLVED_CALL] >= 1u &&
        tally[FP_V_FUNCTION_STATIC] >= 1u &&
        tally[FP_V_VARIADIC] >= 1u) {
        printf("OK\n");
    } else {
        printf("FAIL (global=%zu unresolved=%zu fnstatic=%zu "
               "variadic=%zu)\n", tally[FP_V_IMPURE_GLOBAL],
               tally[FP_V_UNRESOLVED_CALL],
               tally[FP_V_FUNCTION_STATIC], tally[FP_V_VARIADIC]);
        failures++;
    }

    return failures;
}

/* FILE-LOCAL REACH: a pure static is routed through its defining unit
 * while an externally linkable function still goes through its header. */
static int fx_check_candidate_routing(const struct fp_candidate *cands,
                                      long n)
{
    int failures = 0;

    /* A file-local function has no external linkage, so the probe
     * compiles against its defining unit and the candidate says so
     * (emission, link-failure attribution and per-route accounting
     * key off that flag). */
    printf("a pure static function is now a candidate, reached by "
           "including its unit... ");
    {
        const struct fp_candidate *c =
            fx_find(cands, n, "fx_local_only");
        if (c != NULL && c->via_source &&
            strcmp(c->include, "fx.c") == 0) {
            printf("OK (include \"%s\")\n", c->include);
        } else if (c == NULL) {
            printf("FAIL (a pure static was not selected at all)\n");
            failures++;
        } else {
            printf("FAIL (selected but routed through \"%s\", "
                   "via_source=%d — a static is not callable that "
                   "way)\n", c->include, (int)c->via_source);
            failures++;
        }
    }

    printf("an externally linkable function still goes through its "
           "header, not its unit... ");
    {
        const struct fp_candidate *c =
            fx_find(cands, n, "fx_pure_double");
        if (c != NULL && !c->via_source &&
            strcmp(c->include, "fx.h") == 0) {
            printf("OK\n");
        } else {
            printf("FAIL (the header route was not preferred)\n");
            failures++;
        }
    }

    return failures;
}

/* FILE-LOCAL REACH WITHOUT LOSING PURITY: impure statics are refused on
 * the source route too, their callers with them, and the reasons count. */
static int fx_check_filelocal_impurity(const struct fp_candidate *cands,
                                       long n, const size_t *tally)
{
    int failures = 0;

    /* Impurity is judged identically on both routes: a file-local
     * function reading its unit's mutable file-scope object is
     * refused by that named reason. */
    printf("a static function touching file-scope state is still "
           "REFUSED, with a named reason... ");
    {
        int bad = 0;
        if (fx_is_candidate(cands, n, "fx_local_reads_global")) bad++;
        if (fx_is_candidate(cands, n, "fx_local_has_static")) bad++;
        if (fx_is_candidate(cands, n, "fx_local_allocates")) bad++;
        /* And the refusal must propagate: a caller of an impure
         * static is impure too. */
        if (fx_is_candidate(cands, n, "fx_uses_local_global")) bad++;
        if (fx_is_candidate(cands, n, "fx_uses_local_static")) bad++;
        if (fx_is_candidate(cands, n, "fx_uses_local_alloc")) bad++;
        if (bad != 0) {
            printf("FAIL (%d impure file-local function(s) or their "
                   "callers reached the candidate set)\n", bad);
            failures++;
        } else if (tally[FP_V_IMPURE_GLOBAL] < 2u ||
                   tally[FP_V_FUNCTION_STATIC] < 2u ||
                   tally[FP_V_UNRESOLVED_CALL] < 2u) {
            printf("FAIL (refused, but the reasons were not counted: "
                   "global=%zu fnstatic=%zu unresolved=%zu)\n",
                   tally[FP_V_IMPURE_GLOBAL],
                   tally[FP_V_FUNCTION_STATIC],
                   tally[FP_V_UNRESOLVED_CALL]);
            failures++;
        } else {
            printf("OK\n");
        }
    }

    return failures;
}

/* The two closed ends of the accounting: a static in a main()-owning unit
 * is refused for linkage, and the verdicts partition every definition. */
static int fx_check_selection_accounting(const struct fp_candidate *cands,
                                         long n, const size_t *tally,
                                         struct fp_index *ix)
{
    int failures = 0;

    /* A unit that owns main() cannot be included (the driver has its
     * own main()); a pure static in it is unreachable and says so. */
    printf("a static in a unit that owns main() is still refused for "
           "linkage... ");
    if (!fx_is_candidate(cands, n, "fx_unreachable_pure") &&
        tally[FP_V_STATIC_LINKAGE] >= 1u) {
        printf("OK\n");
    } else {
        printf("FAIL (a static in a main()-owning unit reached the "
               "candidate set; STATIC_LINKAGE=%zu)\n",
               tally[FP_V_STATIC_LINKAGE]);
        failures++;
    }

    printf("the verdicts partition every definition found... ");
    {
        size_t sum = 0;
        size_t i;
        for (i = 0; i < (size_t)FP_V_COUNT; i++)
            sum += tally[i];
        if (sum == fp_index_function_count(ix)) {
            printf("OK (%zu)\n", sum);
        } else {
            printf("FAIL (verdicts %zu vs definitions %zu — the "
                   "coverage number would not be an accounting)\n",
                   sum, fp_index_function_count(ix));
            failures++;
        }
    }

    return failures;
}

/* Invalid output buffers must be rejected before scanning or sorting. */
static int fx_selection_bounds(struct fp_index *ix)
{
    struct fp_candidate candidate;
    char names[1][FP_MAX_NAME] = {{0}};
    size_t counts[1] = {0};
    size_t tally[FP_V_COUNT];
    int failures = 0;
    failures += fp_index_select(NULL, &candidate, 1, tally) != -1;
    failures += fp_index_select(ix, &candidate, 1, NULL) != -1;
    failures += fp_index_select(ix, NULL, 1, tally) != -1;
    failures += fp_index_select(ix, NULL, 0, tally) != 0;
    size_t total = 0;
    for (size_t i = 0; i < FP_V_COUNT; i++) total += tally[i];
    failures += total != fp_index_function_count(ix);
    failures += fp_index_top_causes(NULL, FP_V_UNRESOLVED_CALL,
                                    names, counts, 1) != -1;
    failures += fp_index_top_causes(ix, FP_V_UNRESOLVED_CALL,
                                    NULL, counts, 1) != -1;
    failures += fp_index_top_causes(ix, FP_V_UNRESOLVED_CALL,
                                    names, NULL, 1) != -1;
    failures += fp_index_top_causes(ix, FP_V_UNRESOLVED_CALL,
                                    names, counts, -1) != -1;
    failures += fp_index_top_causes(ix, FP_V_UNRESOLVED_CALL,
                                    NULL, NULL, 0) != 0;
    return failures;
}

/* ── candidate selection over a real fixture tree ── */
static int fx_extent_number_check(const char *extent, const char *token,
                                   bool macro)
{
    char dir[PATH_MAX], body[2048];
    const char *files[] = {"extent.h"};
    struct fp_candidate candidates[2] = {0};
    size_t tally[FP_V_COUNT] = {0};
    test_make_tmpdir(dir, sizeof dir, "fingerprint", "extent-number");
    snprintf(body, sizeof(body),
        "#define EXTENT %s\nint extent_number(const int x[%s]) { return x[0]; }\n",
        extent, macro ? "EXTENT" : extent);
    bool written = fx_write(dir, files[0], body);
    struct fp_index *ix = written ? fp_index_build(dir, files, 1) : NULL;
    errno = ERANGE;
    long n = ix ? fp_index_select(ix, candidates, 2, tally) : -1;
    const struct fp_candidate *candidate = fx_find(candidates, n, "extent_number");
    bool ok = candidate && strstr(candidate->shape_text, token) != NULL;
    printf("fingerprint extent %s (%s)... %s\n", extent,
           macro ? "macro" : "literal", ok ? "OK" : "FAIL");
    fp_index_free(ix);
    test_cleanup_tmpdir(dir);
    return ok ? 0 : 1;
}

static int fx_extent_numbers(void)
{
    int failures = 0;
    const struct { const char *text; const char *token; } valid[] = {
        {"0", "a0,"}, {"10", "a10,"}, {"0x10UL", "a16,"},
        {"010u", "a8,"}, {" 10 ", "a10,"},
    };
    const char *invalid[] = {"10abc", "-1", "+10", "18446744073709551616"};
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        failures += fx_extent_number_check(valid[i].text, valid[i].token, false);
        failures += fx_extent_number_check(valid[i].text, valid[i].token, true);
    }
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        failures += fx_extent_number_check(invalid[i], "a?", false);
        failures += fx_extent_number_check(invalid[i], "a?", true);
    }
    char maximum[64], token[80];
    snprintf(maximum, sizeof(maximum), "%luUL", ULONG_MAX);
    snprintf(token, sizeof(token), "a%lu,", ULONG_MAX);
    failures += fx_extent_number_check(maximum, token, false);
    failures += fx_extent_number_check(maximum, token, true);
    return failures;
}

static int fx_scan_fixture_tree(void)
{
    char dir[PATH_MAX];
    const char *files[3];
    struct fp_index *ix = NULL;
    struct fp_candidate *cands = NULL;
    size_t tally[FP_V_COUNT];
    long n = -1;
    int failures = 0;

    test_make_tmpdir(dir, sizeof dir, "fingerprint", "select");
    printf("fixture tree scans... ");
    if (!fx_write(dir, "fx.h", k_fixture_h) ||
        !fx_write(dir, "fx.c", k_fixture_c) ||
        !fx_write(dir, "fxmain.c", k_fixture_main_c)) {
        printf("FAIL (could not write the fixture tree)\n");
        failures++;
    } else {
        files[0] = "fx.h";
        files[1] = "fx.c";
        files[2] = "fxmain.c";
        ix = fp_index_build(dir, files, 3);
        cands = (struct fp_candidate *)calloc(64, sizeof *cands);
        if (ix == NULL || cands == NULL) {
            printf("FAIL (index build)\n");
            failures++;
        } else {
            n = fp_index_select(ix, cands, 64, tally);
            printf("OK (%zu definitions, %ld candidates)\n",
                   fp_index_function_count(ix), n);
        }
    }

    if (n >= 0) {
        failures += fx_check_candidate_admission(cands, n);
        failures += fx_check_refusal_reasons(tally);
        failures += fx_check_candidate_routing(cands, n);
        failures += fx_check_filelocal_impurity(cands, n, tally);
        failures += fx_check_selection_accounting(cands, n, tally, ix);
        failures += fx_selection_bounds(ix);
    }

    free(cands);
    fp_index_free(ix);
    test_cleanup_tmpdir(dir);
    return failures;
}

#if defined(__linux__)
static int fx_wait_pool_case(void)
{
    pid_t pool[3] = {-1, -1, -1};
    pool[0] = fork();
    if (pool[0] == 0) _exit(0);
    if (pool[0] < 0) return 0;
    pool[2] = fork();
    if (pool[2] == 0) _exit(1);
    if (pool[2] < 0) { (void)waitpid(pool[0], NULL, 0); return 0; }
    bool ok = !fp_wait_pool(pool, 3);
    errno = 0;
    bool first = waitpid(pool[0], NULL, WNOHANG) < 0 && errno == ECHILD;
    errno = 0;
    bool last = waitpid(pool[2], NULL, WNOHANG) < 0 && errno == ECHILD;
    return ok && first && last;
}

static int fx_wait_stale_case(void)
{
    char dir[FP_MAX_PATH], driver[PATH_MAX];
    test_make_tmpdir(dir, sizeof dir, "fingerprint", "stale-wait");
    int n = snprintf(driver, sizeof driver, "%s/fp_driver_O2", dir);
    bool ready = n > 0 && (size_t)n < sizeof driver &&
        fx_write(dir, "fp_driver_O2", "#!/bin/sh\nexit 0\n") && chmod(driver, 0700) == 0 &&
        fx_write(dir, "res_A.O2.fill00.txt", "0 OK 00000000000000010000000000000002 9\n") &&
        fx_write(dir, "res_confirm.txt", "0 OK 00000000000000010000000000000002 9\n");
    struct sigaction action = {0}; action.sa_handler = SIG_IGN;
    if (!ready || sigaction(SIGCHLD, &action, NULL) != 0) {
        (void)test_rm_rf_recursive(dir); return 0;
    }
    struct fp_scan_state state = {0};
    (void)snprintf(state.env.work, sizeof state.env.work, "%s", dir);
    state.env.jobs = 1; state.ncands = 1;
    int observed = fp_observe(&state);
    bool no_observation = state.obs && state.obs[0].state == FP_S_ABSENT;
    int confirmed = fp_confirm(&state);
    bool no_confirmation = state.confirm && state.confirm[0].state == FP_S_ABSENT;
    free(state.obs); free(state.confirm); free(state.final); free(state.need_confirm);
    bool removed = test_rm_rf_recursive(dir) == 0;
    return observed == 2 && confirmed == 2 && no_observation && no_confirmation && removed;
}

static int fx_wait_child_case(int mode)
{
    char *const success[] = {"/bin/true", NULL};
    char *const failure[] = {"/bin/false", NULL};
    if (mode == 0) {
        struct sigaction action = {0};
        action.sa_handler = SIG_IGN;
        if (sigaction(SIGCHLD, &action, NULL) != 0) return 0;
        return fp_run(success, NULL, false) < 0;
    }
    if (mode == 1)
        return fp_run(success, NULL, false) == 0 && fp_run(failure, NULL, false) == 1;
    if (mode == 3) return fx_wait_pool_case();
    if (mode == 4) return fx_wait_stale_case();
    pid_t other = fork();
    if (other < 0) return 0;
    if (other == 0) _exit(23);
    int result = fp_wait(-1), status = 0;
    pid_t got;
    do { got = waitpid(other, &status, 0); } while (got < 0 && errno == EINTR);
    return result < 0 && got == other && WIFEXITED(status) && WEXITSTATUS(status) == 23;
}

static bool fx_wait_watchdog(int mode)
{
    int channel[2];
    if (pipe(channel) != 0) return false;
    pid_t child = fork();
    if (child < 0) { close(channel[0]); close(channel[1]); return false; }
    if (child == 0) {
        close(channel[0]);
        int result = fx_wait_child_case(mode);
        ssize_t wrote = write(channel[1], &result, sizeof result);
        close(channel[1]);
        _exit(wrote == (ssize_t)sizeof result ? 0 : 2);
    }
    close(channel[1]);
    struct pollfd event = {.fd = channel[0], .events = POLLIN};
    int polled;
    do { polled = poll(&event, 1, 3000); } while (polled < 0 && errno == EINTR);
    int value = 0;
    ssize_t got = polled > 0 ? read(channel[0], &value, sizeof value) : -1;
    close(channel[0]);
    if (got != (ssize_t)sizeof value) (void)kill(child, SIGKILL);
    int status = 0; pid_t reaped;
    do { reaped = waitpid(child, &status, 0); } while (reaped < 0 && errno == EINTR);
    return got == (ssize_t)sizeof value && value == 1 && reaped == child &&
           WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int fx_wait_regressions(void)
{
    int failures = 0;
    const char *const names[] = {"ignored SIGCHLD refuses unknown child outcome",
        "normal child exit statuses remain exact", "invalid pid never reaps another child",
        "pool drains launched children after invalid pid", "unobservable drivers reject stale results"};
    for (int i = 0; i < 5; i++) {
        bool ok = fx_wait_watchdog(i);
        printf("fingerprint wait %s... %s\n", names[i], ok ? "OK" : "FAIL");
        if (!ok) failures++;
    }
    return failures;
}

static int fx_run_cli(char *const argv[], const char *log)
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        char errpath[PATH_MAX + 32];
        snprintf(errpath, sizeof errpath, "%s.err", log);
        int fd = open(log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        int errfd = open(errpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0 || errfd < 0 || dup2(fd, STDOUT_FILENO) < 0 ||
            dup2(errfd, STDERR_FILENO) < 0) _exit(125);
        close(fd); close(errfd);
        execvp(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

static bool fx_log_has(const char *path, const char *text)
{
    char buf[32768];
    FILE *f = fopen(path, "r");
    if (!f) return false;
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    return strstr(buf, text) != NULL;
}

static bool fx_log_empty(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return false;
    bool empty = fgetc(f) == EOF && !ferror(f);
    fclose(f);
    return empty;
}

static int fx_cli_empty(const char *label, const char *path)
{
    bool ok = fx_log_empty(path);
    printf("fingerprint CLI %s... %s\n", label, ok ? "OK" : "FAIL");
    return !ok;
}

static int fx_cli_check(const char *label, int rc, int expected,
                        const char *log, const char *text)
{
    char errpath[PATH_MAX + 32];
    snprintf(errpath, sizeof errpath, "%s.err", log);
    bool ok = rc == expected && fx_log_has(expected ? errpath : log, text);
    printf("fingerprint CLI %s... %s (exit %d)\n", label, ok ? "OK" : "FAIL", rc);
    return !ok;
}

static bool fx_cli_seed(const char *dir)
{
    return fx_write(dir, "fx.h", "#include <stdint.h>\nuint32_t fx_a(uint32_t x);\nuint32_t fx_b(uint32_t x);\n") &&
        fx_write(dir, "fx.c", "#include \"fx.h\"\nuint32_t fx_a(uint32_t x) { return x * 3u + 1u; }\nuint32_t fx_b(uint32_t x) { return x * 3u + 1u; }\n") &&
        fx_write(dir, "files.txt", "fx.h\nfx.c\n") && fx_write(dir, "empty.txt", "");
}

static int fx_cli_scan_fixture(void)
{
    int failures = 0;
    char dir[PATH_MAX], cwd[PATH_MAX];
    test_make_tmpdir(dir, sizeof dir, "fingerprint", "cli");
    if (!getcwd(cwd, sizeof cwd) || !fx_cli_seed(dir)) {
        (void)test_rm_rf_recursive(dir);
        return 1;
    }
    char root[PATH_MAX + 16], work[PATH_MAX + 16], files[PATH_MAX + 24];
    char empty[PATH_MAX + 24], archive[PATH_MAX + 24], flags[PATH_MAX * 2 + 128];
    char source[PATH_MAX + 16], object[PATH_MAX + 16], lib[PATH_MAX + 24], log[PATH_MAX + 16];
    snprintf(root, sizeof root, "--root=%s", dir);
    snprintf(work, sizeof work, "--work=%s/work", dir);
    snprintf(files, sizeof files, "--files-from=%s/files.txt", dir);
    snprintf(empty, sizeof empty, "--files-from=%s/empty.txt", dir);
    snprintf(archive, sizeof archive, "--archive=%s/libfixture.a", dir);
    snprintf(flags, sizeof flags, "--cflags=-std=c23 -D_POSIX_C_SOURCE=200809L -I%s -I%s/cognition/modules/fingerprint/include", dir, cwd);
#if defined(__clang__)
    const char *compiler = "clang";
#elif defined(__GNUC__)
    const char *compiler = "gcc";
#else
    const char *compiler = "cc";
#endif
    printf("fingerprint CLI compiler: %s\n", compiler);
    char ccarg[PATH_MAX + 16];
    snprintf(ccarg, sizeof ccarg, "--cc=%s", compiler);
    snprintf(source, sizeof source, "%s/fx.c", dir);
    snprintf(object, sizeof object, "%s/fx.o", dir);
    snprintf(lib, sizeof lib, "%s/libfixture.a", dir);
    snprintf(log, sizeof log, "%s/output.log", dir);
    char *bad[] = {"build/bin/fpscan", "--unknown-fixture", NULL};
    failures += fx_cli_check("unknown argument", fx_run_cli(bad, log), 2, log, "fpscan: unknown argument \x27--unknown-fixture\x27");
    failures += fx_cli_empty("refusal stdout empty", log);
    char *none[] = {"build/bin/fpscan", empty, NULL};
    failures += fx_cli_check("empty input", fx_run_cli(none, log), 2, log, "fpscan: empty source list");
    failures += fx_cli_empty("refusal stdout empty", log);
    char errpath[PATH_MAX + 32];
    snprintf(errpath, sizeof errpath, "%s.err", log);
    char *select[] = {"build/bin/fpscan", root, files, "--select-only", NULL};
    int rc = fx_run_cli(select, log);
    failures += fx_cli_check("selection", rc, 0, log, "CAND fx_a");
    failures += fx_cli_check("selection second candidate", rc, 0, log, "CAND fx_b");
    failures += fx_cli_empty("selection stderr empty", errpath);
    char *cc[] = {(char *)compiler, "-std=c23", "-O2", "-c", source, "-o", object, NULL};
    char *ar[] = {"ar", "rcs", lib, object, NULL};
    bool compiled = fx_run_cli(cc, log) == 0 && fx_run_cli(ar, log) == 0;
    printf("fingerprint CLI fixture archive... %s\n", compiled ? "OK" : "FAIL");
    if (!compiled) failures++;
    char missing_work[PATH_MAX + 32], bad_archive[PATH_MAX + 32];
    snprintf(missing_work, sizeof missing_work, "--work=%s/no-parent/work", dir);
    snprintf(bad_archive, sizeof bad_archive, "--archive=%s/missing.a", dir);
    char *badwork[] = {"build/bin/fpscan", root, missing_work, files, NULL};
    failures += fx_cli_check("bad work directory", fx_run_cli(badwork, log), 2, log, "fpscan: cannot create");
    char *badcc[] = {"build/bin/fpscan", root, work, files, archive, flags, "--cc=/nonexistent/fp-cc", "--jobs=1", NULL};
    failures += fx_cli_check("bad compiler", fx_run_cli(badcc, log), 2, log, "generated support unit did not compile");
    char *badarchive[] = {"build/bin/fpscan", root, work, files, bad_archive, flags, ccarg, "--jobs=1", NULL};
    failures += fx_cli_check("bad archive", fx_run_cli(badarchive, log), 2, log, "driver did not link");
    char *scan[] = {"build/bin/fpscan", root, work, files, archive, flags, ccarg, "--jobs=1", NULL};
    rc = compiled ? fx_run_cli(scan, log) : -1;
    failures += fx_cli_check("full run", rc, 0, log, "fingerprintable functions     2");
    failures += fx_cli_check("confirmation", rc, 0, log, "[CONFIRMED]");
    failures += fx_cli_check("confirmed first", rc, 0, log, "fx_a  fx.c:2");
    failures += fx_cli_check("confirmed second", rc, 0, log, "fx_b  fx.c:3");
    failures += fx_cli_empty("full run stderr empty", errpath);
    if (test_rm_rf_recursive(dir) != 0) failures++;
    return failures;
}

#define FX_PARSER_CHECK(label, condition) do { \
    bool passed_ = (condition); \
    printf("fingerprint parser %s... %s\n", (label), passed_ ? "OK" : "FAIL"); \
    if (!passed_) failures++; \
} while (0)

static int fx_parser_collect(const char *dir)
{
    int failures = 0;
    char path[PATH_MAX + 32], line[FP_MAX_NAME + 128];
    char names[4][FP_MAX_NAME] = {{0}};
    snprintf(path, sizeof path, "%s/undefined.err", dir);
    size_t n = fp_collect_undefined(path, names, 0, 4);
    FX_PARSER_CHECK("missing undefined file preserves count", n == 0);
    memset(line, 'X', FP_MAX_NAME + 30);
    line[FP_MAX_NAME + 30] = '\0';
    char body[FP_MAX_NAME + 512];
    snprintf(body, sizeof body, "undefined reference to 'alpha'\nundefined reference to `alpha'\nundefined reference to 9_name!\nundefined reference to !\nundefined reference to %s\n", line);
    bool written = fx_write(dir, "undefined.err", body);
    n = fp_collect_undefined(path, names, 0, 4);
    FX_PARSER_CHECK("quoted duplicate digit and truncated symbols", written && n == 3 && strcmp(names[0], "alpha") == 0 && strcmp(names[1], "9_name") == 0 && strlen(names[2]) == FP_MAX_NAME - 1);
    char capped[4][FP_MAX_NAME] = {{0}};
    n = fp_collect_undefined(path, capped, 0, 1);
    FX_PARSER_CHECK("undefined symbol cap", n == 1 && strcmp(capped[0], "alpha") == 0);
    return failures;
}

static int fx_parser_group(const char *dir)
{
    int failures = 0;
    struct fp_env env = {0};
    snprintf(env.work, sizeof env.work, "%s", dir);
    unsigned char disabled[3] = {0};
    long n = fp_prune_group(&env, 0, NULL, 3, disabled, "");
    FX_PARSER_CHECK("missing map refuses group", n == -1);
    bool ok = fx_write(dir, "fp_probes_0.map", "0 10\n1 20\n2 20\n99 30\n");
    n = fp_prune_group(&env, 0, NULL, 3, disabled, "");
    FX_PARSER_CHECK("missing diagnostics refuses group", ok && n == -1);
    ok = fx_write(dir, "fp_probes_0.err", "fp_probes_0.c:5: error: before\nfp_probes_0.c:20: error: tie\nfp_probes_0.c:20: error: repeated\nfp_probes_0.c:31: error: out of range\n");
    n = fp_prune_group(&env, 0, NULL, 3, disabled, "");
    FX_PARSER_CHECK("nearest marker ties and duplicate errors", ok && n == 1 && disabled[0] == 0 && disabled[1] == 1 && disabled[2] == 0);
    n = fp_prune_group(&env, 0, NULL, 3, disabled, "");
    FX_PARSER_CHECK("no newly disabled refuses group", n == -1);
    return failures;
}

static int fx_parser_link_context(const char *dir, const char *path,
                                  struct fp_candidate *cands, const size_t *groups,
                                  unsigned char *disabled, unsigned char *dirty)
{
    int failures = 0;
    memset(disabled, 0, 4); memset(dirty, 0, 3);
    bool ok = fx_write(dir, "link.err", "x in function `fp_p_3'\nx in function `not_a_probe'\nundefined reference to `unowned'\n");
    long n = fp_prune_link(path, cands, 4, disabled, groups, dirty);
    FX_PARSER_CHECK("nonprobe clears previous context", ok && n == 0 && !disabled[3] && !dirty[2]);
    ok = fx_write(dir, "link.err", "fp_probes_2.o: in function `fp_p_3'\nmultiple definition of `x'\n");
    n = fp_prune_link(path, cands, 4, disabled, groups, dirty);
    FX_PARSER_CHECK("multiple definition disables source group", ok && n == 2 && !disabled[0] && !disabled[1] && disabled[2] && disabled[3] && dirty[2]);
    return failures;
}

static int fx_parser_link(const char *dir)
{
    int failures = 0;
    char path[PATH_MAX + 32];
    snprintf(path, sizeof path, "%s/link.err", dir);
    struct fp_candidate cands[4] = {0};
    snprintf(cands[0].name, sizeof cands[0].name, "same");
    snprintf(cands[1].name, sizeof cands[1].name, "same");
    snprintf(cands[2].name, sizeof cands[2].name, "same");
    snprintf(cands[3].name, sizeof cands[3].name, "other");
    cands[2].via_source = true; cands[3].via_source = true;
    const size_t groups[4] = {0, 1, 2, 2};
    unsigned char disabled[4] = {0}, dirty[3] = {0};
    long n = fp_prune_link(path, cands, 4, disabled, groups, dirty);
    FX_PARSER_CHECK("missing link diagnostics preserves state", n == 0);
    bool ok = fx_write(dir, "link.err", "x in function `fp_p_3'\nundefined reference to `same'\n");
    n = fp_prune_link(path, cands, 4, disabled, groups, dirty);
    FX_PARSER_CHECK("header names take priority over probe", ok && n == 2 && disabled[0] && disabled[1] && !disabled[2] && !disabled[3] && dirty[0] && dirty[1] && !dirty[2]);
    memset(disabled, 0, sizeof disabled); memset(dirty, 0, sizeof dirty);
    disabled[0] = disabled[1] = 1;
    n = fp_prune_link(path, cands, 4, disabled, groups, dirty);
    FX_PARSER_CHECK("disabled names fall through to probe", n == 1 && disabled[3] && !disabled[2] && dirty[2]);
    failures += fx_parser_link_context(dir, path, cands, groups, disabled, dirty);
    return failures;
}

static int fx_numeric_results(const char *dir)
{
    int failures = 0;
    char path[PATH_MAX + 32];
    snprintf(path, sizeof path, "%s/numeric-results.txt", dir);
    const char *bad[] = {
        "+0000000000000010000000000000002",
        "-0000000000000010000000000000002",
        "000000000000000g0000000000000002",
        "000000000000000 0000000000000002",
    };
    for (size_t k = 0; k < sizeof bad / sizeof bad[0]; k++) {
        char row[256];
        struct fp_obs obs = { .state = FP_S_CRASH, .h1 = 7, .h2 = 8 };
        snprintf(row, sizeof row, "0 OK %s 9 fx_rot|fixture.c:1|s(s,s,)\n", bad[k]);
        bool ok = fx_write(dir, "numeric-results.txt", row);
        fp_parse_results(path, &obs, 1);
        FX_PARSER_CHECK("malformed hash preserves observation",
                        ok && obs.state == FP_S_CRASH && obs.h1 == 7 && obs.h2 == 8);
    }
    struct fp_obs obs = {0};
    bool ok = fx_write(dir, "numeric-results.txt",
                       "0 OK FFFFFFFFFFFFFFFF0000000000000002 9\n");
    fp_parse_results(path, &obs, 1);
    FX_PARSER_CHECK("full-width uppercase hash accepted",
                    ok && obs.state == FP_S_OK && obs.h1 == UINT64_MAX && obs.h2 == 2);
    return failures;
}

static int fx_numeric_result_label(const char *dir)
{
    int failures = 0;
    char path[PATH_MAX + 32];
    snprintf(path, sizeof path, "%s/labeled-results.txt", dir);
    struct fp_obs obs = {0};
    bool ok = fx_write(dir, "labeled-results.txt",
                       "0 OK 00000000000000010000000000000002 9 fx_rot|fixture.c:1|s(s,s,)\n");
    fp_parse_results(path, &obs, 1);
    FX_PARSER_CHECK("authentic emitter label accepted",
                    ok && obs.state == FP_S_OK && obs.h1 == 1 && obs.h2 == 2);
    ok = fx_write(dir, "labeled-results.txt",
                  "0 OK 00000000000000030000000000000004 9 fx_rot|fixture.c:1|s(s,s,) extra\n");
    fp_parse_results(path, &obs, 1);
    FX_PARSER_CHECK("extra token rejected atomically", ok && obs.h1 == 1 && obs.h2 == 2);
    return failures;
}

static int fx_numeric_diagnostics(const char *dir)
{
    int failures = 0;
    struct fp_env env = {0};
    snprintf(env.work, sizeof env.work, "%s", dir);
    unsigned char disabled[1] = {0};
    bool ok = fx_write(dir, "fp_probes_0.map", "0 10\n");
    ok = fx_write(dir, "fp_probes_0.err",
                   "fp_probes_0.c:+20: error: sign\n"
                   "fp_probes_0.c: 20: error: space\n"
                   "fp_probes_0.c:20junk: error: suffix\n"
                   "fp_probes_0.c:99999999999999999999999: error: range\n") && ok;
    long n = fp_prune_group(&env, 0, NULL, 1, disabled, "");
    FX_PARSER_CHECK("invalid compiler lines cannot disable probes",
                    ok && n == -1 && disabled[0] == 0);
    struct fp_link_prune_state s = {0};
    const char *line = "fp_probes_2junk.o: in function `fp_p_3junk'";
    fp_link_context(&s, line, strstr(line, "in function `"));
    FX_PARSER_CHECK("invalid linker suffix clears attribution",
                    s.in_group == -1 && s.in_probe == -1);
    line = "fp_probes_2.o: in function `fp_p_3'";
    fp_link_context(&s, line, strstr(line, "in function `"));
    FX_PARSER_CHECK("valid linker delimiters retained", s.in_group == 2 && s.in_probe == 3);
    return failures;
}

static int fx_numeric_jobs(void)
{
    int failures = 0;
    const char *bad[] = {"", "0", "+1", "-1", " 1", "1x", "2147483648",
                         "99999999999999999999999"};
    for (size_t k = 0; k < sizeof bad / sizeof bad[0]; k++) {
        struct fp_scan_state s = { .env.jobs = 8 };
        char arg[128];
        snprintf(arg, sizeof arg, "--jobs=%s", bad[k]);
        int rc = fp_option_rest(&s, arg);
        FX_PARSER_CHECK("invalid jobs leaves state unchanged", rc == 2 && s.env.jobs == 8);
    }
    struct fp_scan_state s = {0};
    int rc = fp_option_rest(&s, "--jobs=2147483647");
    FX_PARSER_CHECK("jobs int boundary accepted", rc == 0 && s.env.jobs == INT_MAX);
    return failures;
}

static int fx_parser_fixtures(void)
{
    char dir[PATH_MAX];
    test_make_tmpdir(dir, sizeof dir, "fingerprint", "parsers");
    int failures = fx_parser_collect(dir) + fx_parser_group(dir) + fx_parser_link(dir);
    failures += fx_numeric_results(dir) + fx_numeric_diagnostics(dir) + fx_numeric_jobs();
    failures += fx_numeric_result_label(dir);
    if (test_rm_rf_recursive(dir) != 0) failures++;
    return failures;
}
#undef FX_PARSER_CHECK

#endif

int test_fingerprint(void)
{
    int failures = 0;
#if defined(__linux__)
    failures += fx_wait_regressions();
    failures += fx_cli_scan_fixture();
    failures += fx_parser_fixtures();
#endif
    const uint64_t shape = 0x0123456789ABCDEFull;
    uint64_t a1 = 0;
    uint64_t a2 = 0;

    failures += fx_check_reproducible_fingerprints(shape, &a1, &a2);
    failures += fx_check_fingerprint_separation(shape, a1, a2);
    failures += fx_scan_fixture_tree();
    failures += fx_extent_numbers();

    return failures;
}
