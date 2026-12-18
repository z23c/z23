/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_testcache — the content-addressed per-group test cache (tests/harness/src/
 * testcache.c). Drives the module against a tiny fixture code index + .zvcs
 * store under ./test-tmp/ (project no-/tmp convention), asserting the four
 * properties the whole design rests on:
 *
 *   1. A group with a bounded, resolvable forward closure is CACHEABLE; a fresh
 *      key has no stored PASS (miss); after store_pass the same key HITS.
 *   2. SOUNDNESS — editing any file IN the closure (a callee body OR an included
 *      header) changes the key, so the old stored PASS no longer hits.
 *   3. SELECTIVITY + persistence — editing a file OUTSIDE the closure leaves the
 *      key unchanged, so the stored PASS still hits across a reopen.
 *   4. UNCACHEABLE cases — an external-input denylisted group and an unresolved
 *      entry symbol are both reported uncacheable (=> they always run).
 *
 * The fixture models a callee chain test_demo_entry -> tc_mid -> tc_leaf plus an
 * unrelated tc_other, so the forward closure is exactly {top, mid, leaf, header}
 * and never tc_other. */

#include "test/test_core.h"
#include "test/testcache.h"
#include "base/safe_alloc.h"
#include "dev_proof_observation_admission.h"
#include "vcs/vcs_object.h"

#include "../../../cognition/modules/codeindex/src/codeindex_priv.h"
#include <sqlite3.h>
#include "codeindex/codeindex_build.h"
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

bool testcache_test_exec_call(const char *b);

/* Each runner process owns its fixture tree. Two independent proof/test
 * processes can now exercise this group concurrently without deleting each
 * other's source, depfiles, signer state, or CAS objects. */
static const char *tc_path(unsigned slot)
{
    static pid_t owner;
    static char paths[7][80];
    pid_t pid = getpid();
    if (owner != pid) {
        (void)snprintf(paths[0], sizeof(paths[0]),
                       "test-tmp/tc_cache_fix.%ld", (long)pid);
        (void)snprintf(paths[1], sizeof(paths[1]),
                       "test-tmp/tc_cache_store.%ld", (long)pid);
        (void)snprintf(paths[2], sizeof(paths[2]),
                       "test-tmp/tc_cache_fix2.%ld", (long)pid);
        (void)snprintf(paths[3], sizeof(paths[3]),
                       "test-tmp/tc_capsule.%ld", (long)pid);
        (void)snprintf(paths[4], sizeof(paths[4]),
                       "test-tmp/tc_capsule2.%ld", (long)pid);
        (void)snprintf(paths[5], sizeof(paths[5]),
                       "test-tmp/tc_action_a.%ld", (long)pid);
        (void)snprintf(paths[6], sizeof(paths[6]),
                       "test-tmp/tc_action_b.%ld", (long)pid);
        owner = pid;
    }
    return slot < 7 ? paths[slot] : NULL;
}

static bool tc_shell(const char *fmt, ...)
{
    char cmd[512];
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(cmd, sizeof(cmd), fmt, args);
    va_end(args);
    return n >= 0 && (size_t)n < sizeof(cmd) && system(cmd) == 0;
}

#define TC_FIX tc_path(0)
#define TC_STORE tc_path(1)
#define TC_AFIX tc_path(5)
#define TC_AFIX2 tc_path(6)

#define TC_CHECK(name, expr) do {                                    \
    if (expr) { printf("  testcache: %s... OK\n", (name)); }         \
    else { printf("  testcache: %s... FAIL\n", (name)); failures++; }\
} while (0)

/* Write <base>/<rel>, creating parent dirs (same idiom as the sibling tests). */
static bool mk_write(const char *base, const char *rel, const char *content)
{
    char full[4096];
    snprintf(full, sizeof(full), "%s/%s", base, rel);
    /* create every parent component, including the fixture root itself */
    for (char *p = full + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(full, 0755); *p = '/'; }
    }
    FILE *f = fopen(full, "wb");
    if (!f) return false;
    size_t n = content ? strlen(content) : 0;
    if (n && fwrite(content, 1, n, f) != n) { fclose(f); return false; }
    fclose(f);
    return true;
}

static const char *TC_TOP =
    "/* core/modules/net/src/tc_top.c — the group entry point. */\n"
    "#include \"net/tc.h\"\n"
    "int test_demo_entry(void)\n"
    "{\n"
    "    return tc_mid() + 1;\n"
    "}\n";

static const char *TC_MID =
    "/* core/modules/net/src/tc_mid.c — middle of the callee chain. */\n"
    "#include \"net/tc.h\"\n"
    "int tc_mid(void)\n"
    "{\n"
    "    return tc_leaf() * 2;\n"
    "}\n";

static const char *TC_LEAF_A =
    "/* core/modules/net/src/tc_leaf.c — the leaf (pristine). */\n"
    "#include \"net/tc.h\"\n"
    "int tc_leaf(void)\n"
    "{\n"
    "    return 7;\n"
    "}\n";

static const char *TC_LEAF_B =
    "/* core/modules/net/src/tc_leaf.c — the leaf (edited body). */\n"
    "#include \"net/tc.h\"\n"
    "int tc_leaf(void)\n"
    "{\n"
    "    return 4242;\n"
    "}\n";

/* The entry file with an out-of-closure exec planted: the verdict depends on
 * a tree-built binary the closure key never hashes, so the exec rail must
 * refuse caching. The signal lives in a comment-free code line; a twin
 * comment-only variant proves the scanner does not fire on prose. */
static const char *TC_TOP_EXEC =
    "/* core/modules/net/src/tc_top.c — the entry, exec-signal variant. */\n"
    "#include \"net/tc.h\"\n"
    "#include <stdio.h>\n"
    "int test_demo_entry(void)\n"
    "{\n"
    "    FILE *p = popen(\"build/bin/frobnicate --check\", \"r\");\n"
    "    return p ? tc_mid() : 1;\n"
    "}\n";

static const char *TC_TOP_EXEC_COMMENTED =
    "/* core/modules/net/src/tc_top.c — signals in prose only. */\n"
    "#include \"net/tc.h\"\n"
    "/* Mentions popen(\"build/bin/frobnicate\") and execv(argv[0]) in a\n"
    " * comment, and tools/lint/check_something.sh by name below. */\n"
    "// tools/lint/check_other.sh mentioned in a line comment too.\n"
    "int test_demo_entry(void)\n"
    "{\n"
    "    return tc_mid() + 1;\n"
    "}\n";

/* A PARAMETERIZED artifact literal: the bytes to exec are chosen at runtime,
 * so no file content can be bound at probe time — refuse even when some
 * artifact exists. */
static const char *TC_TOP_EXEC_FMT =
    "/* core/modules/net/src/tc_top.c — format-string exec variant. */\n"
    "#include \"net/tc.h\"\n"
    "#include <stdio.h>\n"
    "int test_demo_entry(void)\n"
    "{\n"
    "    FILE *p = popen(\"build/bin/%s --check\", \"r\");\n"
    "    return p ? tc_mid() : 1;\n"
    "}\n";

/* A make exec: the verdict reads the Makefile, which no content binding of a
 * single artifact can cover — always refuse. */
static const char *TC_TOP_EXEC_MAKE =
    "/* core/modules/net/src/tc_top.c — make-exec variant. */\n"
    "#include \"net/tc.h\"\n"
    "#include <stdlib.h>\n"
    "int test_demo_entry(void)\n"
    "{\n"
    "    return system(\"make frobnicate\") == 0 ? tc_mid() : 1;\n"
    "}\n";

/* A leaf OUTSIDE the rail's scanned set (not the entry file, not a harness
 * helper) carrying the same planted signal. The forward closure is
 * name-resolved, so a closure routinely carries files the group never
 * executes; the rail must not refuse over a passenger file's bytes. */
static const char *TC_LEAF_EXEC =
    "/* core/modules/net/src/tc_leaf.c — the leaf (passenger-signal variant). */\n"
    "#include \"net/tc.h\"\n"
    "#include <stdio.h>\n"
    "int tc_leaf(void)\n"
    "{\n"
    "    FILE *p = popen(\"build/bin/frobnicate --check\", \"r\");\n"
    "    return p ? 0 : 1;\n"
    "}\n";

static const char *TC_OTHER_A =
    "/* core/modules/net/src/tc_other.c — NOT reachable from the entry (pristine). */\n"
    "#include \"net/tc.h\"\n"
    "int tc_other(void)\n"
    "{\n"
    "    return 99;\n"
    "}\n";

static const char *TC_OTHER_B =
    "/* core/modules/net/src/tc_other.c — NOT reachable from the entry (edited). */\n"
    "#include \"net/tc.h\"\n"
    "int tc_other(void)\n"
    "{\n"
    "    return 123456;\n"
    "}\n";

static const char *TC_H_A =
    "/* core/modules/net/include/net/tc.h — fixture header (pristine). */\n"
    "#ifndef NET_TC_H\n"
    "#define NET_TC_H\n"
    "int test_demo_entry(void);\n"
    "int tc_mid(void);\n"
    "int tc_leaf(void);\n"
    "int tc_other(void);\n"
    "#endif\n";

static const char *TC_H_B =
    "/* core/modules/net/include/net/tc.h — fixture header (edited comment). */\n"
    "#ifndef NET_TC_H\n"
    "#define NET_TC_H\n"
    "/* an added line that changes the header's content hash */\n"
    "int test_demo_entry(void);\n"
    "int tc_mid(void);\n"
    "int tc_leaf(void);\n"
    "int tc_other(void);\n"
    "#endif\n";

/* An X-macro registry, the shape of the 26 tracked *.def files (`git ls-files
 * '*.def' | wc -l`), 17 of which the compiler currently lists as a prerequisite
 * of 29 translation units. It is a compiler prerequisite exactly like a header,
 * and changing it changes the translation unit's behavior exactly like a
 * header. */
static const char *TC_DEF_A =
    "/* core/modules/net/include/net/tc_registry.def — pristine. */\n"
    "TC_ROW(alpha, 1)\n"
    "TC_ROW(beta, 2)\n";

static const char *TC_DEF_B =
    "/* core/modules/net/include/net/tc_registry.def — a row added. */\n"
    "TC_ROW(alpha, 1)\n"
    "TC_ROW(beta, 2)\n"
    "TC_ROW(gamma, 3)\n";

static const char *TC_RUNNER_A = "int main(void) { return 0; }\n";
static const char *TC_RUNNER_B = "int main(void) { return 1; }\n";

static bool write_harness_sources(const char *root)
{
    return mk_write(root, "tests/harness/src/test_parallel.c", TC_RUNNER_A) &&
           mk_write(root, "tests/harness/src/testcache.c",
                    "int cache_policy(void) { return 1; }\n") &&
           mk_write(root, "tests/harness/include/test/test_core.h",
                    "#define TEST_CORE 1\n") &&
           mk_write(root, "tests/harness/include/test/testcache.h",
                    "#define TEST_CACHE 1\n");
}

static bool write_harness_depfiles(const char *root)
{
    return mk_write(root, "build/obj/test_parallel.d",
                    "build/obj/test_parallel.o: "
                    "tests/harness/src/test_parallel.c "
                    "tests/harness/include/test/test_core.h\n") &&
           mk_write(root, "build/obj/testcache.d",
                    "build/obj/testcache.o: tests/harness/src/testcache.c "
                    "tests/harness/include/test/testcache.h\n");
}

/* Write the fixture with the given leaf/other/header/def variants + depfiles so
 * the include closure resolves. Sources are written BEFORE depfiles so the
 * depfiles are always the newest bytes in the fixture — the include-graph
 * freshness guard requires the graph to be at least as new as its inputs. */
static bool write_fixture_full(const char *top, const char *leaf,
                               const char *other,
                               const char *hdr, const char *def)
{
    return write_harness_sources(TC_FIX) &&
           mk_write(TC_FIX, "core/modules/net/src/tc_top.c", top) &&
           mk_write(TC_FIX, "core/modules/net/src/tc_mid.c", TC_MID) &&
           mk_write(TC_FIX, "core/modules/net/src/tc_leaf.c", leaf) &&
           mk_write(TC_FIX, "core/modules/net/src/tc_other.c", other) &&
           mk_write(TC_FIX, "core/modules/net/include/net/tc.h", hdr) &&
           mk_write(TC_FIX, "core/modules/net/include/net/tc_registry.def", def) &&
           mk_write(TC_FIX, "build/obj/tc_top.d",
                    "build/obj/tc_top.o: core/modules/net/src/tc_top.c "
                    "core/modules/net/include/net/tc.h "
                    "core/modules/net/include/net/tc_registry.def\n") &&
           mk_write(TC_FIX, "build/obj/tc_mid.d",
                    "build/obj/tc_mid.o: core/modules/net/src/tc_mid.c "
                    "core/modules/net/include/net/tc.h\n") &&
           mk_write(TC_FIX, "build/obj/tc_leaf.d",
                    "build/obj/tc_leaf.o: core/modules/net/src/tc_leaf.c "
                    "core/modules/net/include/net/tc.h\n") &&
           mk_write(TC_FIX, "build/obj/tc_other.d",
                    "build/obj/tc_other.o: core/modules/net/src/tc_other.c "
                    "core/modules/net/include/net/tc.h\n") &&
           write_harness_depfiles(TC_FIX);
}

static bool write_fixture(const char *leaf, const char *other, const char *hdr)
{
    return write_fixture_full(TC_TOP, leaf, other, hdr, TC_DEF_A);
}

/* Does `path` contain `needle`? Used by the source-contract assertions below,
 * which pin runner/gate behavior this module cannot reach from a fixture.
 *
 * Reads the WHOLE file, growing the buffer. A fixed 256 KB buffer was a silent
 * correctness hole rather than a limit: the Makefile is ~330 KB, so the last
 * ~68 KB — which is where the `ci` retry recipe this file asserts on lives —
 * was simply invisible, and a truncated read is indistinguishable from "the
 * string is absent". Every way this can fail to see the whole file now prints
 * a diagnostic instead of returning a bare false. */
static bool file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        printf("  testcache: file_contains: cannot open %s\n", path);
        return false;
    }
    size_t cap = 1u << 16, len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        fclose(f);
        printf("  testcache: file_contains: out of memory reading %s\n", path);
        return false;
    }
    for (;;) {
        if (len + 1 == cap) {
            char *grown = realloc(buf, cap * 2);
            if (!grown) {
                free(buf);
                fclose(f);
                printf("  testcache: file_contains: out of memory growing to "
                       "%zu bytes for %s\n", cap * 2, path);
                return false;
            }
            buf = grown;
            cap *= 2;
        }
        size_t n = fread(buf + len, 1, cap - 1 - len, f);
        len += n;
        if (n == 0) break;
    }
    bool read_error = ferror(f) != 0;
    fclose(f);
    if (read_error) {
        free(buf);
        printf("  testcache: file_contains: read error on %s after %zu byte(s)"
               "\n", path, len);
        return false;
    }
    buf[len] = '\0';
    /* strstr stops at the first NUL. Every file scanned here is text, so a NUL
     * means the scan is not covering what the caller thinks it is — say so
     * rather than silently searching a prefix. */
    if (memchr(buf, '\0', len) != NULL)
        printf("  testcache: file_contains: %s contains a NUL byte — the scan "
               "covers only the bytes before it\n", path);
    bool found = strstr(buf, needle) != NULL;
    free(buf);
    return found;
}

/* AND several file_contains() pins into one boolean without spending an
 * extra `&&` per pin inside test_testcache() itself — that function is
 * cyclomatic-complexity-pinned, and a multi-line source-contract check
 * otherwise grows it one decision point per additional needle. */
static bool file_contains_all(const char *path, const char *const *needles,
                              size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (!file_contains(path, needles[i])) return false;
    return true;
}

/* Caller-environment preservation.
 *
 * Phase H must move ZCL_STRESS_TESTS to prove it is in the key. `test.c` runs
 * this group IN-PROCESS (test.c:1463) with 125 further group calls after it,
 * and one of those — test_shielded_spend_slice at test.c:1600 — reads
 * getenv("ZCL_STRESS_TESTS") at call time to decide whether to run its gate.
 * Clearing the variable unconditionally on the way out silently switched that
 * group onto its SKIP path under `ZCL_STRESS_TESTS=1`, and the run still exited
 * 0. test_parallel forks per group so it never saw this. One group is the
 * blast radius today only because of where the call sits in test.c — nothing
 * stops the next in-process group from landing after this one. Any variable
 * this group moves goes through this pair. */
struct tc_envsave { char *val; bool was_set; };

static void tc_env_capture(struct tc_envsave *s, const char *name)
{
    const char *v = getenv(name);
    s->was_set = (v != NULL);
    s->val = v ? strdup(v) : NULL;
    /* strdup failure would make the restore lie about the caller's value; a
     * loud abort of the assertion beats a silent downgrade to "was unset". */
    if (s->was_set && !s->val)
        printf("  testcache: tc_env_capture: strdup(%s) failed\n", name);
}

static void tc_env_restore(struct tc_envsave *s, const char *name)
{
    if (s->was_set && s->val) setenv(name, s->val, 1);
    else                      unsetenv(name);
    free(s->val);
    s->val = NULL;
    s->was_set = false;
}

/* ── Phase PB: batched proof-reuse lookup ───────────────────────────────
 * The routed-group preflight must probe a whole required set through ONE
 * process, ONE testcache_open, ONE verified dep graph, and the shared
 * path→SHA3 memo — and get byte-identical per-group verdicts. The fixture
 * below is 32 entries test_demo_q01..q32, each with a PRIVATE top file
 * calling the SHARED tc_mid()/tc_leaf() pair under the shared header and
 * registry, so every closure overlaps on 4 of 5 files and the memo has
 * something real to share. Each helper returns its own failure count so
 * test_testcache() itself stays at its pinned complexity. */
#define TC_QN 32
#define TC_FIX2 tc_path(2)

static void tc_qname(int i, char out[64])
{
    snprintf(out, 64, "test_demo_q%02d", i);
}

/* One private entry source. `add` is extra arithmetic inside the return
 * ("" pristine, " + 1000" edited) so an in-closure edit touches exactly
 * one group's closure. */
static bool tc_write_q_source(int i, const char *add)
{
    char rel[128];
    char body[576];
    snprintf(rel, sizeof(rel), "core/modules/net/src/tc_q%02d.c", i);
    snprintf(body, sizeof(body),
             "/* core/modules/net/src/tc_q%02d.c — batch entry. */\n"
             "#include \"net/tc.h\"\n"
             "int test_demo_q%02d(void)\n"
             "{\n"
             "    return tc_mid() + tc_leaf()%s;\n"
             "}\n",
             i, i, add ? add : "");
    return mk_write(TC_FIX, rel, body);
}

static bool tc_write_q_depfile(int i)
{
    char rel[128];
    char body[576];
    snprintf(rel, sizeof(rel), "build/obj/tc_q%02d.d", i);
    snprintf(body, sizeof(body),
             "build/obj/tc_q%02d.o: core/modules/net/src/tc_q%02d.c "
             "core/modules/net/include/net/tc.h "
             "core/modules/net/include/net/tc_registry.def\n",
             i, i);
    return mk_write(TC_FIX, rel, body);
}

/* The four base depfiles, byte-identical to write_fixture_full above:
 * sources are always (re)written BEFORE depfiles so the graph stays the
 * newest bytes in the fixture and the freshness guard holds. */
static bool write_batch_depfiles(void)
{
    bool ok = mk_write(TC_FIX, "build/obj/tc_top.d",
                       "build/obj/tc_top.o: core/modules/net/src/tc_top.c "
                       "core/modules/net/include/net/tc.h "
                       "core/modules/net/include/net/tc_registry.def\n") &&
              mk_write(TC_FIX, "build/obj/tc_mid.d",
                       "build/obj/tc_mid.o: core/modules/net/src/tc_mid.c "
                       "core/modules/net/include/net/tc.h\n") &&
              mk_write(TC_FIX, "build/obj/tc_leaf.d",
                       "build/obj/tc_leaf.o: core/modules/net/src/tc_leaf.c "
                       "core/modules/net/include/net/tc.h\n") &&
              mk_write(TC_FIX, "build/obj/tc_other.d",
                       "build/obj/tc_other.o: core/modules/net/src/tc_other.c "
                       "core/modules/net/include/net/tc.h\n");
    for (int i = 1; i <= TC_QN; i++)
        if (!tc_write_q_depfile(i)) ok = false;
    return write_harness_depfiles(TC_FIX) && ok;
}

static bool write_batch_fixture(void)
{
    bool ok = write_harness_sources(TC_FIX) &&
              mk_write(TC_FIX, "core/modules/net/src/tc_top.c", TC_TOP) &&
              mk_write(TC_FIX, "core/modules/net/src/tc_mid.c", TC_MID) &&
              mk_write(TC_FIX, "core/modules/net/src/tc_leaf.c", TC_LEAF_A) &&
              mk_write(TC_FIX, "core/modules/net/src/tc_other.c", TC_OTHER_A) &&
              mk_write(TC_FIX, "core/modules/net/include/net/tc.h", TC_H_A) &&
              mk_write(TC_FIX, "core/modules/net/include/net/tc_registry.def",
                       TC_DEF_A);
    if (!ok) return false;
    for (int i = 1; i <= TC_QN; i++)
        if (!tc_write_q_source(i, "")) return false;
    return write_batch_depfiles();
}

/* Field-for-field probe identity (reason text is derived from the code,
 * but compare it anyway: a divergent message is a divergent decision). */
static bool tc_probe_equal(const struct testcache_probe *a,
                           const struct testcache_probe *b)
{
    return a->key_valid == b->key_valid &&
           a->cacheable == b->cacheable &&
           a->hit == b->hit &&
           a->hit_flaky == b->hit_flaky &&
           a->n_closure == b->n_closure &&
           a->code == b->code &&
           strcmp(a->reason, b->reason) == 0 &&
           memcmp(a->key, b->key, 32) == 0;
}

static uint64_t tc_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u +
           (uint64_t)ts.tv_nsec / 1000000u;
}

/* A one-shot open must perform its own freshness walk without enrolling or
 * sealing a memo, even when this process already opened the same index. */
static bool tc_one_shot_read(struct testcache_probe *out)
{
    uint64_t walks = codeindex_test_freshness_walks();
    uint64_t enrollments = codeindex_test_watch_enrollments();
    uint64_t seals = codeindex_test_freshness_seals();
    struct testcache *tc = testcache_open_one_shot(TC_FIX);
    if (!tc) return false;
    struct codeindex *ci = testcache_test_codeindex(tc);
    bool ok = ci && ci->one_shot &&
              codeindex_test_freshness_walks() > walks &&
              codeindex_test_watch_enrollments() == enrollments &&
              codeindex_test_freshness_seals() == seals;
    testcache_probe_group(tc, "test_demo_entry", out);
    ok = ok && out->key_valid && out->cacheable;
    testcache_close(tc);
    return ok;
}

static bool tc_regular_read(struct testcache_probe *out)
{
    struct testcache *tc = testcache_open(TC_FIX);
    if (!tc) return false;
    testcache_probe_group(tc, "test_demo_entry", out);
    testcache_close(tc);
    return out->key_valid && out->cacheable;
}

static int tc_one_shot_freshness(void)
{
    int failures = 0;
    struct testcache_probe original = {0}, same = {0}, changed = {0}, check = {0};
    bool ok = write_fixture(TC_LEAF_A, TC_OTHER_A, TC_H_A);
    ok = ok && tc_regular_read(&original);
    ok = ok && tc_one_shot_read(&same);
    TC_CHECK("one-shot walks without a seal and matches the live key",
             ok && tc_probe_equal(&original, &same));
    ok = write_fixture(TC_LEAF_B, TC_OTHER_A, TC_H_A);
    ok = ok && tc_one_shot_read(&changed);
    ok = ok && tc_regular_read(&check);
    TC_CHECK("one-shot sees changed source and refreshed depfiles",
             ok && tc_probe_equal(&changed, &check) &&
             memcmp(original.key, changed.key, sizeof(original.key)) != 0);
    return failures;
}

/* Store one PASS per batch entry so parity covers HIT as well as MISS. */
static bool tc_batch_seed(char names[TC_QN][64])
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool stored = tc != NULL;
    for (int i = 0; stored && i < TC_QN; i++) {
        struct testcache_probe p;
        testcache_probe_group(tc, names[i], &p);
        if (p.cacheable) testcache_store_pass(tc, p.key);
        else stored = false;
    }
    if (tc) testcache_close(tc);
    return stored;
}

static bool tc_cache_size(sqlite3 *db, int *out)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "PRAGMA cache_size", -1, &stmt, NULL) != SQLITE_OK)
        return false;
    bool ok = sqlite3_step(stmt) == SQLITE_ROW;
    if (ok) *out = sqlite3_column_int(stmt, 0);
    if (sqlite3_finalize(stmt) != SQLITE_OK) ok = false;
    return ok;
}

static int tc_deny_cache_set(void *ctx, int action, const char *a,
                             const char *b, const char *db, const char *source)
{
    (void)db;
    (void)source;
    if (action == SQLITE_PRAGMA && a && b && strcmp(a, "cache_size") == 0) {
        (*(int *)ctx)++;
        return SQLITE_DENY;
    }
    return SQLITE_OK;
}

enum tc_pager_case { TC_PAGER_LIVE, TC_PAGER_SNAPSHOT, TC_PAGER_DENIED };

struct tc_large_batch {
    struct testcache *tc;
    sqlite3 *db;
    const char **names;
    struct testcache_probe *out;
    const struct testcache_probe *hit;
    const struct testcache_probe *refused;
};

static bool tc_large_rows_equal(const struct tc_large_batch *f, size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (!tc_probe_equal(&f->out[i], i == 0 ? f->hit : f->refused))
            return false;
    return true;
}

static bool tc_large_run(struct tc_large_batch *f, size_t count,
                         int expected_cache, bool compare_rows)
{
    int current = 0;
    if (!testcache_probe_groups(f->tc, f->names, NULL, count, f->out) ||
        !tc_cache_size(f->db, &current) || current != expected_cache)
        return false;
    return !compare_rows || tc_large_rows_equal(f, count);
}

static bool tc_large_execute(struct tc_large_batch *f, enum tc_pager_case mode)
{
    const size_t count = 1024;
    int denied = 0;
    bool ok = sqlite3_exec(f->db, "PRAGMA cache_size=-2000", NULL, NULL, NULL)
              == SQLITE_OK;
    if (ok && mode == TC_PAGER_LIVE)
        ok = tc_large_run(f, count - 1, -2000, true);
    if (ok && mode == TC_PAGER_DENIED)
        ok = sqlite3_set_authorizer(f->db, tc_deny_cache_set, &denied)
             == SQLITE_OK;
    if (ok)
        ok = tc_large_run(f, count,
                          mode == TC_PAGER_LIVE ? -8192 : -2000,
                          mode != TC_PAGER_SNAPSHOT);
    if (ok && mode == TC_PAGER_DENIED) ok = denied > 0;
    if (mode == TC_PAGER_DENIED)
        (void)sqlite3_set_authorizer(f->db, NULL, NULL);
    return ok;
}

static bool tc_large_batch_case(enum tc_pager_case mode, const char *hit_name,
                                const char *refused_name,
                                const struct testcache_probe *hit,
                                const struct testcache_probe *refused)
{
    const size_t count = 1024;
    const char *changed[] = {"core/modules/net/src/tc_other.c"};
    struct tc_large_batch f = {.hit = hit, .refused = refused};
    f.names = calloc(count, sizeof(*f.names));
    f.out = calloc(count, sizeof(*f.out));
    f.tc = mode == TC_PAGER_SNAPSHOT
        ? testcache_open_snapshot(TC_FIX, changed, 1) : testcache_open(TC_FIX);
    struct codeindex *ci = testcache_test_codeindex(f.tc);
    f.db = ci && ci->store ? ci_store_db(ci->store) : NULL;
    bool ok = f.names && f.out && f.db;
    if (ok) {
        for (size_t i = 0; i < count; i++)
            f.names[i] = refused_name;
        f.names[0] = hit_name;
        ok = tc_large_execute(&f, mode);
    }
    if (f.tc) testcache_close(f.tc);
    free(f.out);
    free(f.names);
    return ok;
}

static int tc_large_batch_parity(const char *hit_name, const char *refused_name,
                                 const struct testcache_probe *hit,
                                 const struct testcache_probe *refused)
{
    int failures = 0;
    TC_CHECK("large live batch tunes pager and matches solo probes",
             tc_large_batch_case(TC_PAGER_LIVE, hit_name, refused_name, hit, refused));
    TC_CHECK("large snapshot batch keeps its pager profile",
             tc_large_batch_case(TC_PAGER_SNAPSHOT, hit_name, refused_name, hit, refused));
    TC_CHECK("denied pager tuning preserves profile and solo probes",
             tc_large_batch_case(TC_PAGER_DENIED, hit_name, refused_name, hit, refused));
    return failures;
}

/* Acceptance 2: one handle serving N groups returns exactly what N fresh
 * handles return — key, code, hit, cacheable — including a denylisted and
 * an unresolved slot that must not perturb their neighbours. */
static int tc_batch_parity(void)
{
    int failures = 0;
    static char names[TC_QN][64];
    static const char *ptrs[TC_QN + 2];
    for (int i = 0; i < TC_QN; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
    }
    ptrs[TC_QN] = "test_explorer_index";
    ptrs[TC_QN + 1] = "test_no_such_symbol_zzz";
    TC_CHECK("batch fixture writes", write_batch_fixture());
    TC_CHECK("batch verdict store starts empty",
             tc_shell("rm -rf %s/.zvcs", TC_FIX));
    TC_CHECK("every batch entry is cacheable for seeding",
             tc_batch_seed(names));
    static struct testcache_probe solo[TC_QN + 2], batched[TC_QN + 2];
    for (size_t k = 0; k < TC_QN + 2; k++) {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) testcache_probe_group(tc, ptrs[k], &solo[k]);
        if (tc) testcache_close(tc);
    }
    TC_CHECK("solo probes hit their seeded PASSes",
             solo[0].cacheable && solo[0].hit &&
             solo[TC_QN - 1].cacheable && solo[TC_QN - 1].hit);
    {
        struct testcache *tc = testcache_open(TC_FIX);
        bool served = false;
        if (tc) {
            served = testcache_probe_groups(tc, ptrs, NULL, TC_QN + 2,
                                            batched);
            testcache_close(tc);
        }
        TC_CHECK("one handle serves the whole 34-slot set", served);
    }
    {
        bool equal = true;
        for (size_t k = 0; k < TC_QN + 2; k++)
            if (!tc_probe_equal(&solo[k], &batched[k])) equal = false;
        TC_CHECK("batch key/code/hit/cacheable == solo for every slot",
                 equal);
    }
    TC_CHECK("denylisted slot stays uncacheable inside the batch",
             !batched[TC_QN].cacheable &&
             batched[TC_QN].code == TESTCACHE_R_EXTERNAL_INPUT);
    TC_CHECK("unresolved slot stays uncacheable inside the batch",
             !batched[TC_QN + 1].cacheable &&
             batched[TC_QN + 1].code == TESTCACHE_R_ENTRY_UNRESOLVED);
    failures += tc_large_batch_parity(ptrs[0], ptrs[TC_QN],
                                      &solo[0], &solo[TC_QN]);
    return failures;
}

/* Count executions, including empty terminal pages, on the fixture's own
 * index connection. Closure walks on unrelated units do not count. */
static int tc_harness_trace(unsigned event, void *ctx, void *stmt, void *detail)
{
    if (event != SQLITE_TRACE_STMT || !detail || !strstr(detail, "dep_path"))
        return 0;
    char *sql = sqlite3_expanded_sql(stmt);
    if (sql && (strstr(sql, "'tests/harness/src/test_parallel.c'") ||
                strstr(sql, "'tests/harness/src/testcache.c'")))
        (*(size_t *)ctx)++;
    sqlite3_free(sql);
    return 0;
}

static bool tc_harness_batch_equal(struct testcache *tc, const char *const *names,
                                   const struct testcache_probe expected[8])
{
    struct testcache_probe out[8];
    if (!testcache_probe_groups(tc, names, NULL, 8, out)) return false;
    for (size_t i = 0; i < 8; i++)
        if (!tc_probe_equal(&out[i], &expected[i])) return false;
    return true;
}

static bool tc_harness_batch_queries(struct testcache *tc, const char *const *names,
                                     const struct testcache_probe expected[8])
{
    struct codeindex *ci = testcache_test_codeindex(tc);
    sqlite3 *db = ci && ci->store ? ci_store_db(ci->store) : NULL;
    size_t queries = 0;
    if (!db || sqlite3_trace_v2(db, SQLITE_TRACE_STMT, tc_harness_trace,
                                &queries) != SQLITE_OK) return false;
    size_t counts[3];
    bool ok = true;
    for (size_t run = 0; run < 3; run++) {
        queries = 0;
        if (run == 2) zcl_alloc_fault_fail_next("trc_batch_harness");
        if (!tc_harness_batch_equal(tc, names, expected)) ok = false;
        if (run == 2) {
            if (zcl_alloc_fault_armed_label()) ok = false;
            zcl_alloc_fault_clear();
        }
        counts[run] = queries;
    }
    (void)sqlite3_trace_v2(db, 0, NULL, NULL);
    printf("  testcache: harness page queries for 8 groups: %zu, repeat %zu, "
           "allocation fallback %zu\n", counts[0], counts[1], counts[2]);
    return ok && counts[0] > 0 && counts[1] == counts[0] &&
           counts[2] == 8 * counts[0];
}

/* The large snapshot pager fixture has only one eligible group. Exercise
 * replay on the same unrelated edit with eight distinct seeded closures. */
static bool tc_snapshot_harness_queries(const char *const *names)
{
    const char *changed[] = {"core/modules/net/src/tc_other.c"};
    struct testcache *tc = testcache_open_snapshot(TC_FIX, changed, 1);
    if (!tc) return false;
    struct testcache_probe solo[8];
    bool ok = true;
    for (size_t i = 0; i < 8; i++) {
        testcache_probe_group(tc, names[i], &solo[i]);
        if (!solo[i].cacheable || !solo[i].hit) ok = false;
    }
    ok = ok && tc_harness_batch_queries(tc, names, solo);
    testcache_close(tc);
    return ok;
}

/* Acceptance 3: overlapping closures hash each unchanged file once per
 * batch — the existing path→SHA3 memo, now observable via stats. */
static int tc_batch_stats(void)
{
    int failures = 0;
    static char names[8][64];
    static const char *ptrs[8];
    for (int i = 0; i < 8; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
    }
    TC_CHECK("stats fixture writes", write_batch_fixture());
    TC_CHECK("stats verdict store starts empty",
             tc_shell("rm -rf %s/.zvcs", TC_FIX));
    struct testcache *tc = testcache_open(TC_FIX);
    TC_CHECK("stats cache opens", tc != NULL);
    if (tc) {
        static struct testcache_probe out[8];
        bool served = testcache_probe_groups(tc, ptrs, NULL, 8, out);
        TC_CHECK("batch of 8 served", served);
        TC_CHECK("each closure is its 5 files (1 private + 4 shared)",
                 out[0].n_closure == 5 && out[7].n_closure == 5);
        struct testcache_stats s;
        testcache_stats(tc, &s);
        TC_CHECK("8 overlapping closures cost 8 closure queries",
                 s.closure_queries == 8);
        TC_CHECK("16 unique files read once (8 private, 4 shared, 4 harness)",
                 s.file_hash_reads == 16);
        TC_CHECK("the other 56 file visits hit the memo",
                 s.file_hash_memo_hits == 8u * 9u - 16u);
        TC_CHECK("content bytes flow through SHA3",
                 s.sha3_content_bytes > 0);
        TC_CHECK("one verdict lookup per cacheable group",
                 s.verdict_lookups == 8 && s.verdict_hits == 0);
        for (int i = 0; i < 8; i++)
            if (out[i].cacheable) testcache_store_pass(tc, out[i].key);
        bool served2 = testcache_probe_groups(tc, ptrs, NULL, 8, out);
        TC_CHECK("second batch served from the same handle", served2);
        struct testcache_stats s2;
        testcache_stats(tc, &s2);
        TC_CHECK("second batch reads no file twice",
                 s2.file_hash_reads == 16);
        TC_CHECK("stored PASSes all hit",
                 s2.verdict_lookups == 16 && s2.verdict_hits == 8);
        testcache_stats_reset(tc);
        struct testcache_stats s3;
        testcache_stats(tc, &s3);
        TC_CHECK("stats reset zeroes every counter",
                 s3.closure_queries == 0 && s3.file_hash_reads == 0 &&
                 s3.file_hash_memo_hits == 0 &&
                 s3.sha3_content_bytes == 0 && s3.verdict_lookups == 0 &&
                 s3.verdict_hits == 0);
        bool served3 = testcache_probe_groups(tc, ptrs, NULL, 8, out);
        TC_CHECK("observability reset changes no verdict",
                 served3 && out[0].hit && out[7].hit);
        TC_CHECK("one harness scan per batch with exact allocation fallback",
                 tc_harness_batch_queries(tc, ptrs, out));
        testcache_close(tc);
    }
    TC_CHECK("snapshot replays one harness scan and matches eight solo hits",
             tc_snapshot_harness_queries(ptrs));
    return failures;
}

/* Acceptance 4: the invalidation matrix. Two private-top edits move only
 * their own keys; a shared-header edit moves all 32; an unrelated edit moves
 * none. Depfiles are refreshed after every content edit (as a rebuild
 * would) so the matrix measures content reach, not graph staleness. One
 * helper per matrix step so each stays under the complexity cap. */
static bool tc_inv_baseline(const char *const *ptrs, uint8_t k0[TC_QN][32])
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool ok = tc != NULL;
    if (tc) {
        static struct testcache_probe out[TC_QN];
        ok = testcache_probe_groups(tc, ptrs, NULL, TC_QN, out);
        for (int i = 0; ok && i < TC_QN; i++) {
            if (!out[i].cacheable) ok = false;
            else {
                memcpy(k0[i], out[i].key, 32);
                testcache_store_pass(tc, out[i].key);
            }
        }
        testcache_close(tc);
    }
    return ok;
}

static bool tc_inv_private(const char *const *ptrs,
                           const uint8_t k0[TC_QN][32], int second)
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool selective = false;
    if (tc) {
        static struct testcache_probe out[TC_QN];
        selective = testcache_probe_groups(tc, ptrs, NULL, TC_QN, out);
        for (int i = 0; selective && i < TC_QN; i++) {
            bool edited = i == 6 || i == second;
            bool moved = memcmp(k0[i], out[i].key, 32) != 0;
            if (edited ? (!moved || out[i].hit) : (moved || !out[i].hit))
                selective = false;
        }
        testcache_close(tc);
    }
    return selective;
}

static bool tc_inv_header(const char *const *ptrs,
                          const uint8_t k0[TC_QN][32],
                          uint8_t k2[TC_QN][32])
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool all_moved = false;
    if (tc) {
        static struct testcache_probe out[TC_QN];
        all_moved = testcache_probe_groups(tc, ptrs, NULL, TC_QN, out);
        for (int i = 0; all_moved && i < TC_QN; i++) {
            if (memcmp(k0[i], out[i].key, 32) == 0) all_moved = false;
            if (out[i].hit) all_moved = false;
        }
        for (int i = 0; all_moved && i < TC_QN; i++)
            memcpy(k2[i], out[i].key, 32);
        testcache_close(tc);
    }
    return all_moved;
}

static bool tc_inv_unrelated(const char *const *ptrs,
                             const uint8_t k2[TC_QN][32])
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool none_moved = false;
    if (tc) {
        static struct testcache_probe out[TC_QN];
        none_moved = testcache_probe_groups(tc, ptrs, NULL, TC_QN, out);
        for (int i = 0; none_moved && i < TC_QN; i++)
            if (memcmp(k2[i], out[i].key, 32) != 0) none_moved = false;
        testcache_close(tc);
    }
    return none_moved;
}

static int tc_batch_invalidation(void)
{
    int failures = 0;
    static char names[TC_QN][64];
    static const char *ptrs[TC_QN];
    for (int i = 0; i < TC_QN; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
    }
    TC_CHECK("matrix fixture writes", write_batch_fixture());
    TC_CHECK("matrix verdict store starts empty",
             tc_shell("rm -rf %s/.zvcs", TC_FIX));
    static uint8_t k0[TC_QN][32];
    static uint8_t k2[TC_QN][32];
    TC_CHECK("baseline keys stored for all 32",
             tc_inv_baseline(ptrs, k0));
    TC_CHECK("private-top edit of q07", tc_write_q_source(7, " + 1000") &&
             write_batch_depfiles());
    TC_CHECK("private edit invalidates only the group that reaches it",
             tc_inv_private(ptrs, k0, -1));
    TC_CHECK("independent private-top edit of q19",
             tc_write_q_source(19, " + 2000") && write_batch_depfiles());
    TC_CHECK("both private edits invalidate only their own groups",
             tc_inv_private(ptrs, k0, 18));
    TC_CHECK("shared-header edit", mk_write(TC_FIX,
             "core/modules/net/include/net/tc.h", TC_H_B) &&
             write_batch_depfiles());
    TC_CHECK("shared-header edit moves all 32 keys to MISS",
             tc_inv_header(ptrs, k0, k2));
    TC_CHECK("unrelated-source edit",
             mk_write(TC_FIX, "core/modules/net/src/tc_other.c",
                      TC_OTHER_B) && write_batch_depfiles());
    TC_CHECK("unrelated edit moves no key", tc_inv_unrelated(ptrs, k2));
    TC_CHECK("matrix fixture restored", write_batch_fixture());
    return failures;
}

/* Acceptance 5+6: a stale or missing graph stays fail-closed per slot,
 * and the coverage-gating env keeps its key separation across the batch.
 * One helper per step so each stays under the complexity cap. */
static bool tc_fc_stale(const char *const *ptrs)
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool stale = false;
    if (tc) {
        static struct testcache_probe out[8];
        stale = testcache_probe_groups(tc, ptrs, NULL, 8, out);
        for (int i = 0; stale && i < 8; i++)
            if (out[i].cacheable ||
                out[i].code != TESTCACHE_R_GRAPH_STALE) stale = false;
        testcache_close(tc);
    }
    return stale;
}

static bool tc_fc_missing(const char *const *ptrs)
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool missing = false;
    if (tc) {
        static struct testcache_probe out[8];
        missing = testcache_depfile_count(tc) == 0 &&
                  testcache_probe_groups(tc, ptrs, NULL, 8, out);
        for (int i = 0; missing && i < 8; i++)
            if (out[i].cacheable ||
                out[i].code != TESTCACHE_R_NO_INCLUDE_GRAPH)
                missing = false;
        testcache_close(tc);
    }
    return missing;
}

static bool tc_fc_nonstress(const char *const *ptrs, uint8_t kn[8][32])
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool ok = tc != NULL;
    if (tc) {
        static struct testcache_probe out[8];
        ok = testcache_probe_groups(tc, ptrs, NULL, 8, out);
        for (int i = 0; ok && i < 8; i++) {
            if (!out[i].cacheable) ok = false;
            else memcpy(kn[i], out[i].key, 32);
        }
        testcache_close(tc);
    }
    return ok;
}

static bool tc_fc_stress(const char *const *ptrs,
                         const uint8_t kn[8][32])
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool split = false;
    if (tc) {
        static struct testcache_probe out[8];
        split = testcache_probe_groups(tc, ptrs, NULL, 8, out);
        for (int i = 0; split && i < 8; i++)
            if (!out[i].cacheable ||
                memcmp(kn[i], out[i].key, 32) == 0) split = false;
        testcache_close(tc);
    }
    return split;
}

static int tc_batch_failclosed(void)
{
    int failures = 0;
    static char names[8][64];
    static const char *ptrs[8];
    for (int i = 0; i < 8; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
    }
    TC_CHECK("fail-closed fixture writes", write_batch_fixture());
    TC_CHECK("fail-closed verdict store starts empty",
             tc_shell("rm -rf %s/.zvcs", TC_FIX));
    TC_CHECK("leaf touched newer than its depfiles",
             tc_shell("touch %s/core/modules/net/src/tc_leaf.c", TC_FIX));
    TC_CHECK("stale graph fails every slot closed", tc_fc_stale(ptrs));
    TC_CHECK("depfile tree removed (fresh-clone shape)",
             tc_shell("rm -rf %s/build", TC_FIX));
    TC_CHECK("missing graph fails every slot closed", tc_fc_missing(ptrs));
    TC_CHECK("fixture restored for the env split", write_batch_fixture());
    static uint8_t kn[8][32];
    struct tc_envsave st;
    tc_env_capture(&st, "ZCL_STRESS_TESTS");
    /* The non-stress baseline must be captured with the flag absent even
     * when the ambient runner exports ZCL_STRESS_TESTS=1; otherwise the
     * baseline IS the stress key and the split below cannot separate. */
    unsetenv("ZCL_STRESS_TESTS");
    TC_CHECK("non-stress keys captured", tc_fc_nonstress(ptrs, kn));
    setenv("ZCL_STRESS_TESTS", "1", 1);
    TC_CHECK("stress env separates all 8 keys", tc_fc_stress(ptrs, kn));
    tc_env_restore(&st, "ZCL_STRESS_TESTS");
    return failures;
}

/* Acceptance 7: load-flaky PASSes still announce their flake per slot,
 * and an activated proof-contract slot keeps its never-reusable identity
 * without disturbing its neighbours. One helper per step so each stays
 * under the complexity cap; every helper opens its own handle over the
 * same on-disk verdict store. */
static bool tc_sp_activated(const char *const *ptrs,
                            const enum zcl_test_proof_contract *mixed)
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool ok = tc != NULL;
    if (tc) {
        static struct testcache_probe ord[8], out[8];
        ok = testcache_probe_groups(tc, ptrs, NULL, 8, ord) &&
             testcache_probe_groups(tc, ptrs, mixed, 8, out);
        ok = ok && out[0].key_valid && !out[0].cacheable && !out[0].hit &&
             !out[0].hit_flaky &&
             out[0].code == TESTCACHE_R_ACTIVE_PROOF_CONTRACT &&
             memcmp(out[0].key, ord[0].key, 32) != 0;
        testcache_close(tc);
    }
    return ok;
}

static bool tc_sp_neighbours(const char *const *ptrs,
                             const enum zcl_test_proof_contract *mixed)
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool neighbours = tc != NULL;
    if (tc) {
        static struct testcache_probe ord[8], out[8];
        neighbours = testcache_probe_groups(tc, ptrs, NULL, 8, ord) &&
                     testcache_probe_groups(tc, ptrs, mixed, 8, out);
        for (int i = 1; neighbours && i < 8; i++)
            if (!tc_probe_equal(&ord[i], &out[i])) neighbours = false;
        testcache_close(tc);
    }
    return neighbours;
}

static bool tc_sp_flaky(const char *const *ptrs)
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool ok = tc != NULL;
    if (tc) {
        static struct testcache_probe out[8];
        ok = testcache_probe_groups(tc, ptrs, NULL, 8, out);
        for (int i = 1; ok && i < 8; i++) {
            if (!out[i].cacheable) ok = false;
            else testcache_store_pass(tc, out[i].key);
        }
        if (ok) testcache_store_pass_flaky(tc, out[1].key);
        ok = ok && testcache_probe_groups(tc, ptrs, NULL, 8, out);
        ok = ok && out[1].hit && out[1].hit_flaky;
        for (int i = 2; ok && i < 8; i++)
            if (!out[i].hit || out[i].hit_flaky) ok = false;
        testcache_close(tc);
    }
    return ok;
}

static int tc_batch_special(void)
{
    int failures = 0;
    static char names[8][64];
    static const char *ptrs[8];
    for (int i = 0; i < 8; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
    }
    TC_CHECK("special fixture writes", write_batch_fixture());
    TC_CHECK("special verdict store starts empty",
             tc_shell("rm -rf %s/.zvcs", TC_FIX));
    static const enum zcl_test_proof_contract mixed[8] = {
        ZCL_TEST_PROOF_STRESS, ZCL_TEST_PROOF_NONE, ZCL_TEST_PROOF_NONE,
        ZCL_TEST_PROOF_NONE, ZCL_TEST_PROOF_NONE, ZCL_TEST_PROOF_NONE,
        ZCL_TEST_PROOF_NONE, ZCL_TEST_PROOF_NONE,
    };
    TC_CHECK("activated slot keeps identity but never reuses",
             tc_sp_activated(ptrs, mixed));
    TC_CHECK("neighbours unaffected by the activated slot",
             tc_sp_neighbours(ptrs, mixed));
    TC_CHECK("flaky verdicts report per slot", tc_sp_flaky(ptrs));
    return failures;
}

/* The selector concern behind dropping vanished prerequisites: a retained
 * object root whose live epoch still names a header this checkout moved.
 * The include graph keeps that edge, so the activated proof has no complete
 * input set: it still runs fresh, mints no identity, and says why. Groups
 * whose closure never reads the vanished path keep their ordinary answer. */
#define TC_RETIRED_EPOCH \
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

static bool tc_write_retired_epoch(void)
{
    return mk_write(TC_FIX, "build/rel/epochs/" TC_RETIRED_EPOCH "/tc_q01.d",
                    "build/rel/tc_q01.o: core/modules/net/src/tc_q01.c "
                    "core/modules/net/include/net/tc.h "
                    "core/modules/net/include/net/tc_retired.h\n") &&
           mk_write(TC_FIX, "build/rel/.current-epoch",
                    TC_RETIRED_EPOCH "\n");
}

static bool tc_vanished_probe(const char *const *ptrs,
                              const enum zcl_test_proof_contract *mixed)
{
    struct testcache *tc = testcache_open(TC_FIX);
    bool ok = tc != NULL;
    if (tc) {
        static struct testcache_probe out[2];
        ok = testcache_probe_groups(tc, ptrs, mixed, 2, out);
        printf("  testcache: vanished input slot0=%s (%s) slot1=%s\n",
               testcache_reason_label(out[0].code), out[0].reason,
               testcache_reason_label(out[1].code));
        ok = ok && !out[0].key_valid && !out[0].cacheable && !out[0].hit &&
             out[0].code == TESTCACHE_R_INPUT_MISSING &&
             out[1].cacheable && out[1].code == TESTCACHE_R_OK;
        testcache_close(tc);
    }
    return ok;
}

static int tc_batch_vanished(void)
{
    int failures = 0;
    static char names[2][64];
    static const char *ptrs[2];
    for (int i = 0; i < 2; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
    }
    static const enum zcl_test_proof_contract mixed[2] = {
        ZCL_TEST_PROOF_STRESS, ZCL_TEST_PROOF_NONE,
    };
    TC_CHECK("vanished-input fixture writes",
             write_batch_fixture() && tc_write_retired_epoch());
    TC_CHECK("a vanished input refuses identity and names the stale graph",
             tc_vanished_probe(ptrs, mixed));
    TC_CHECK("retired epoch removed",
             tc_shell("rm -rf %s/build/rel", TC_FIX));
    return failures;
}

/* One receiver store serves an identical second candidate tree, but a real
 * shared-header edit in that tree invalidates all eight observed inputs. */
static bool tc_cross_tree_probe(const char *root, const char *const *names,
                                const uint8_t keys[8][32], bool want_hit)
{
    struct testcache *tc = testcache_open(root);
    bool ok = tc != NULL;
    if (tc) {
        struct testcache_probe out[8];
        ok = testcache_probe_groups(tc, names, NULL, 8, out);
        for (int i = 0; ok && i < 8; i++) {
            bool same = memcmp(keys[i], out[i].key, 32) == 0;
            if (!out[i].cacheable || out[i].hit != want_hit ||
                same != want_hit) ok = false;
        }
        testcache_close(tc);
    }
    return ok;
}

static bool tc_harness_graph_refuses(const char *name)
{
    struct testcache *tc = testcache_open(TC_FIX2);
    bool refused = false;
    if (tc) {
        struct testcache_probe p;
        testcache_probe_group(tc, name, &p);
        refused = !p.key_valid && !p.cacheable && !p.hit &&
                  p.code == TESTCACHE_R_HARNESS_GRAPH;
        struct testcache_probe ordinary = p;
        testcache_probe_group_proof(tc, name, ZCL_TEST_PROOF_STRESS, &p);
        refused = refused && !p.key_valid && !p.cacheable && !p.hit &&
                  p.code == TESTCACHE_R_HARNESS_GRAPH;
        const char *names[] = {name, name};
        const enum zcl_test_proof_contract contracts[] = {
            ZCL_TEST_PROOF_NONE, ZCL_TEST_PROOF_STRESS
        };
        struct testcache_probe out[2];
        refused = refused && testcache_probe_groups(tc, names, contracts, 2, out) &&
                  tc_probe_equal(&out[0], &ordinary) &&
                  tc_probe_equal(&out[1], &p);
        testcache_close(tc);
    }
    return refused;
}

/* Two full pages per unit. Both name the same 128 headers, so preserving
 * multiplicity pushes the ordered inventory past 32 KiB in the second unit. */
static bool tc_wide_harness_depfile(const char *unit, bool make_headers)
{
    char body[20 * 1024], dep[128];
    int n = snprintf(body, sizeof(body),
                     "build/obj/%s.o: tests/harness/src/%s.c", unit, unit);
    if (n < 0 || (size_t)n >= sizeof(body)) return false;
    size_t used = (size_t)n;
    for (unsigned i = 0; i < 128; i++) {
        char path[160];
        snprintf(path, sizeof(path), "tests/harness/include/test/wide_%0100u.h", i);
        if (make_headers && !mk_write(TC_FIX2, path, "/* wide */\n")) return false;
        n = snprintf(body + used, sizeof(body) - used, " %s", path);
        if (n < 0 || (size_t)n >= sizeof(body) - used) return false;
        used += (size_t)n;
    }
    if (used + 2 > sizeof(body)) return false;
    memcpy(body + used, "\n", 2);
    snprintf(dep, sizeof(dep), "build/obj/%s.d", unit);
    return mk_write(TC_FIX2, dep, body);
}

static bool tc_wide_harness_parity(const char *name)
{
    if (!tc_wide_harness_depfile("test_parallel", true) ||
        !tc_wide_harness_depfile("testcache", false)) return false;
    struct testcache *tc = testcache_open(TC_FIX2);
    if (!tc) return false;
    struct testcache_probe solo, out[2];
    const char *names[] = {name, name};
    testcache_probe_group(tc, name, &solo);
    testcache_stats_reset(tc);
    bool ok = solo.cacheable && testcache_probe_groups(tc, names, NULL, 2, out) &&
              tc_probe_equal(&solo, &out[0]) && tc_probe_equal(&solo, &out[1]);
    struct testcache_stats stats;
    testcache_stats(tc, &stats);
    testcache_close(tc);
    return ok && stats.file_hash_reads == 0 &&
           stats.file_hash_memo_hits == 2u * (5u + 2u + 2u * 128u);
}

/* Acceptance 8: keys and stored PASSes survive a handle restart and a
 * second physical tree; only changed actual closure bytes force a miss. */
static int tc_batch_restart_crosstree(void)
{
    int failures = 0;
    char names[8][64];
    const char *ptrs[8];
    for (int i = 0; i < 8; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
    }
    TC_CHECK("restart fixture writes", write_batch_fixture());
    struct tc_envsave caller_store;
    tc_env_capture(&caller_store, "ZCL_TESTCACHE_STORE_ROOT");
    TC_CHECK("receiver verdict store starts empty",
             tc_shell("rm -rf %s", TC_STORE) &&
             mkdir(TC_STORE, 0755) == 0 &&
             setenv("ZCL_TESTCACHE_STORE_ROOT", TC_STORE, 1) == 0);
    uint8_t k1[8][32] = {{0}};
    {
        struct testcache *tc = testcache_open(TC_FIX);
        bool ok = tc != NULL;
        if (tc) {
            struct testcache_probe first[8];
            ok = testcache_probe_groups(tc, ptrs, NULL, 8, first);
            for (int i = 0; ok && i < 8; i++) {
                if (!first[i].cacheable || first[i].hit) ok = false;
                else {
                    memcpy(k1[i], first[i].key, 32);
                    testcache_store_pass(tc, first[i].key);
                }
            }
            testcache_close(tc);
        }
        TC_CHECK("first candidate stores eight exact PASS inputs", ok);
    }
    TC_CHECK("restart reuses eight eligible PASSes",
             tc_cross_tree_probe(TC_FIX, ptrs, k1, true));
    TC_CHECK("second physical tree copies the fixture",
             tc_shell("rm -rf %s && cp -rp %s %s && rm -rf %s/.zvcs",
                      TC_FIX2, TC_FIX, TC_FIX2, TC_FIX2));
    TC_CHECK("unchanged second candidate reuses eight PASSes",
             tc_cross_tree_probe(TC_FIX2, ptrs, k1, true));
    TC_CHECK("second candidate edits shared header",
             mk_write(TC_FIX2, "core/modules/net/include/net/tc.h", TC_H_B) &&
             mk_write(TC_FIX2, "build/obj/tc_q01.d",
                      "build/obj/tc_q01.o: core/modules/net/src/tc_q01.c "
                      "core/modules/net/include/net/tc.h "
                      "core/modules/net/include/net/tc_registry.def\n"));
    TC_CHECK("shared dependency invalidates all eight PASSes",
             tc_cross_tree_probe(TC_FIX2, ptrs, k1, false));
    TC_CHECK("second candidate edits common runner source",
             mk_write(TC_FIX2, "core/modules/net/include/net/tc.h", TC_H_A) &&
             mk_write(TC_FIX2, "tests/harness/src/test_parallel.c",
                      TC_RUNNER_B) && write_harness_depfiles(TC_FIX2));
    TC_CHECK("runner edit invalidates all eight PASSes",
             tc_cross_tree_probe(TC_FIX2, ptrs, k1, false));
    TC_CHECK("missing runner depfile is a named refusal",
             tc_shell("rm -f %s/build/obj/test_parallel.d", TC_FIX2) &&
             tc_harness_graph_refuses(ptrs[0]));
    TC_CHECK("oversized shared harness retains every page and repeated path",
             tc_wide_harness_parity(ptrs[0]));
    TC_CHECK("second tree removed", tc_shell("rm -rf %s", TC_FIX2));
    tc_env_restore(&caller_store, "ZCL_TESTCACHE_STORE_ROOT");
    return failures;
}

/* The 1/8/32 cost shape: 32 fresh opens (today's per-group-process cost
 * in miniature) against one open serving 1, 8, and 32 groups. Timings are
 * diagnostic — the committed guarantee is the stats shape in
 * tc_batch_stats; ratios are reported, never asserted, so a loaded host
 * cannot flake the suite. */
static int tc_batch_perf(void)
{
    int failures = 0;
    static char names[TC_QN][64];
    static const char *ptrs[TC_QN];
    for (int i = 0; i < TC_QN; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
    }
    TC_CHECK("perf fixture writes", write_batch_fixture());
    TC_CHECK("perf verdict store starts empty",
             tc_shell("rm -rf %s/.zvcs", TC_FIX));
    static struct testcache_probe out[TC_QN];
    uint64_t t0 = tc_now_ms();
    for (int i = 0; i < TC_QN; i++) {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) testcache_probe_group(tc, names[i], &out[i]);
        if (tc) testcache_close(tc);
    }
    uint64_t indiv_ms = tc_now_ms() - t0;
    uint64_t each_ms[3] = {0, 0, 0};
    size_t each_n[3] = {1, 8, 32};
    bool served = true;
    for (int s = 0; s < 3; s++) {
        struct testcache *tc = testcache_open(TC_FIX);
        t0 = tc_now_ms();
        if (tc)
            served = testcache_probe_groups(tc, ptrs, NULL, each_n[s],
                                            out) && served;
        else
            served = false;
        each_ms[s] += tc_now_ms() - t0;
        if (tc) testcache_close(tc);
    }
    printf("  testcache: batch-perf: individual-32=%llums"
           " batch-1=%llums batch-8=%llums batch-32=%llums\n",
           (unsigned long long)indiv_ms, (unsigned long long)each_ms[0],
           (unsigned long long)each_ms[1], (unsigned long long)each_ms[2]);
    TC_CHECK("batch path serves 1, 8, and 32", served);
    return failures;
}

/* ── Phase PC: the probe capsule ────────────────────────────────────────
 * One proof cycle must pay graph/index setup once: the preflight batch is
 * serialized beside proof scratch (source/candidate identity, toolkey/env
 * digest, dep-graph facts, ordered slots, capsule SHA3) and the test
 * dimension consumes it instead of reopening. The capsule hash is
 * INTEGRITY ONLY — it never addresses a verdict and never gates a skip by
 * itself; every slot still carries its own key/code/cacheable/hit. Each
 * helper returns its own failure count so test_testcache() stays pinned. */
#define TC_CAP tc_path(3)
#define TC_CAP2 tc_path(4)

/* The standard 8-slot set: six ordinary entries, one activated
 * proof-contract slot, one denylisted slot. */
static void tc_cap_ptrs(char names[7][64], const char **ptrs,
                        enum zcl_test_proof_contract *mixed)
{
    for (int i = 0; i < 7; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
        mixed[i] = (i == 6) ? ZCL_TEST_PROOF_STRESS : ZCL_TEST_PROOF_NONE;
    }
    ptrs[7] = "test_explorer_index";
    mixed[7] = ZCL_TEST_PROOF_NONE;
}

static void tc_cap_bindings(struct testcache_capsule_bindings *b)
{
    memset(b, 0, sizeof(*b));
    memset(b->source_id, 'a', 64);
    memset(b->mutation_id, 'b', 64);
    memset(b->source_cas, 'c', 64);
    b->source_cas_present = true;
    memset(b->graph_root, 'd', 64);
    b->graph_root_present = true;
}

/* Slot identity minus the free-text reason (the capsule carries codes,
 * not messages; the reader re-derives labels from codes). */
static bool tc_capslot_equal(const struct testcache_probe *a,
                             const struct testcache_probe *b)
{
    return a->key_valid == b->key_valid &&
           a->cacheable == b->cacheable &&
           a->hit == b->hit &&
           a->hit_flaky == b->hit_flaky &&
           a->n_closure == b->n_closure &&
           a->code == b->code &&
           memcmp(a->key, b->key, 32) == 0;
}

static bool tc_read_file(const char *path, uint8_t *buf, size_t cap,
                         size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    size_t n = 0;
    int c;
    if (!f || !buf || !len_out) {
        if (f) fclose(f);
        return false;
    }
    while ((c = fgetc(f)) != EOF) {
        if (n >= cap) {
            fclose(f);
            return false;
        }
        buf[n++] = (uint8_t)c;
    }
    fclose(f);
    *len_out = n;
    return n > 0;
}

static bool tc_write_file(const char *path, const uint8_t *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f || !buf) {
        if (f) fclose(f);
        return false;
    }
    bool ok = fwrite(buf, 1, len, f) == len;
    fclose(f);
    return ok;
}

/* Acceptance: write → consume with identical bindings returns every slot
 * byte-identical (minus reason text), with provenance intact. */
/* Seed the batch fixture, store PASSes, reprobe: the second probe must
 * hit every stored key. */
static int tc_cap_phase_seed(const char **ptrs,
                             const enum zcl_test_proof_contract *mixed,
                             struct testcache_probe *batch)
{
    int failures = 0;
    struct testcache *tc = testcache_open(TC_FIX);
    bool ok = tc != NULL;
    if (tc) {
        ok = testcache_probe_groups(tc, ptrs, mixed, 8, batch);
        for (int i = 0; ok && i < 8; i++)
            if (batch[i].cacheable) testcache_store_pass(tc, batch[i].key);
        ok = ok && testcache_probe_groups(tc, ptrs, mixed, 8, batch);
        testcache_close(tc);
    }
    TC_CHECK("capsule batch hits its stored PASSes",
             ok && batch[0].hit && batch[5].hit);
    return failures;
}

/* Write the capsule from the batch handle under the test bindings. */
static int tc_cap_phase_write(const char **ptrs,
                              const enum zcl_test_proof_contract *mixed,
                              const struct testcache_probe *batch,
                              const struct testcache_capsule_bindings *bind)
{
    int failures = 0;
    struct testcache *tc = testcache_open(TC_FIX);
    bool written = false;
    if (tc) {
        written = testcache_capsule_write(tc, TC_CAP, ptrs, mixed, 8,
                                          batch, bind);
        testcache_close(tc);
    }
    TC_CHECK("capsule writes from the batch handle", written);
    return failures;
}

/* Consume under identical bindings: every slot byte-identical, denylist
 * and proof-contract semantics intact. */
static int tc_cap_phase_verify(const struct testcache_probe *batch,
                               const struct testcache_capsule_bindings *bind)
{
    int failures = 0;
    static struct testcache_capsule_slot slots[8];
    struct testcache_capsule_info info;
    char why[64];
    bool consumed = testcache_capsule_consume(TC_CAP, bind, slots, 8,
                                              &info, why, sizeof(why));
    bool same;
    TC_CHECK("capsule consumes with identical bindings", consumed);
    same = consumed && info.n_slots == 8 && info.dep_count == 38;
    for (int i = 0; same && i < 8; i++)
        if (!tc_capslot_equal(&batch[i], &slots[i].probe)) same = false;
    TC_CHECK("every slot returns byte-identical (34-slot parity shape)",
             same);
    TC_CHECK("denylisted + activated slots survive with semantics",
             consumed && !slots[7].probe.cacheable &&
             slots[7].probe.code == TESTCACHE_R_EXTERNAL_INPUT &&
             slots[6].probe.key_valid &&
             !slots[6].probe.cacheable &&
             slots[6].probe.code ==
                 TESTCACHE_R_ACTIVE_PROOF_CONTRACT);
    return failures;
}

/* A cap that cannot fit the slots refuses, and scratch is removed. */
static int tc_cap_phase_fit(const struct testcache_capsule_bindings *bind)
{
    int failures = 0;
    static struct testcache_capsule_slot slots[8];
    struct testcache_capsule_info info;
    char why[64];
    TC_CHECK("capsule that cannot fit its slots refuses",
             !testcache_capsule_consume(TC_CAP, bind, slots, 4, &info,
                                        why, sizeof(why)));
    TC_CHECK("capsule scratch removed", tc_shell("rm -f %s", TC_CAP));
    return failures;
}

static int tc_capsule_roundtrip(void)
{
    int failures = 0;
    static char names[7][64];
    static const char *ptrs[8];
    static enum zcl_test_proof_contract mixed[8];
    static struct testcache_probe batch[8];
    struct testcache_capsule_bindings bind;
    tc_cap_ptrs(names, ptrs, mixed);
    TC_CHECK("capsule fixture writes", write_batch_fixture());
    TC_CHECK("capsule verdict store starts empty",
             tc_shell("rm -rf %s/.zvcs", TC_FIX));
    failures += tc_cap_phase_seed(ptrs, mixed, batch);
    tc_cap_bindings(&bind);
    failures += tc_cap_phase_write(ptrs, mixed, batch, &bind);
    failures += tc_cap_phase_verify(batch, &bind);
    failures += tc_cap_phase_fit(&bind);
    return failures;
}

/* Acceptance: any corruption — flipped byte (header, bindings, or slot
 * region), truncation, trailing garbage, empty, missing — refuses. A
 * reordered capsule is byte-different, so the SHA3 over ordered slots
 * rejects it the same way the flips below do. */
static int tc_capsule_tamper(void)
{
    int failures = 0;
    static char names[7][64];
    static const char *ptrs[8];
    static enum zcl_test_proof_contract mixed[8];
    tc_cap_ptrs(names, ptrs, mixed);
    TC_CHECK("tamper fixture writes", write_batch_fixture());
    struct testcache_capsule_bindings bind;
    tc_cap_bindings(&bind);
    {
        struct testcache *tc = testcache_open(TC_FIX);
        bool written = false;
        if (tc) {
            static struct testcache_probe batch[8];
            written = testcache_probe_groups(tc, ptrs, mixed, 8, batch) &&
                      testcache_capsule_write(tc, TC_CAP, ptrs, mixed, 8,
                                              batch, &bind);
            testcache_close(tc);
        }
        TC_CHECK("tamper capsule writes", written);
    }
    static uint8_t bytes[1 << 20];
    size_t len = 0;
    TC_CHECK("tamper capsule reads back",
             tc_read_file(TC_CAP, bytes, sizeof(bytes), &len));
    static const size_t flips[] = {10, 60, 0};
    for (size_t f = 0; f < 3; f++) {
        static uint8_t bent[1 << 20];
        static struct testcache_capsule_slot slots[8];
        struct testcache_capsule_info info;
        char why[64];
        size_t at = flips[f] == 0 ? len - 40 : flips[f];
        bool rejected = false;
        if (at < len) {
            memcpy(bent, bytes, len);
            bent[at] ^= 0x01;
            if (tc_write_file(TC_CAP2, bent, len))
                rejected = !testcache_capsule_consume(TC_CAP2, &bind, slots,
                                                       8, &info, why, sizeof(why)) &&
                           why[0] != '\0';
        }
        TC_CHECK("flipped byte refuses with a reason", rejected);
    }
    {
        static struct testcache_capsule_slot slots[8];
        struct testcache_capsule_info info;
        char why[64];
        bool trunc = tc_write_file(TC_CAP2, bytes, len / 2) &&
                     !testcache_capsule_consume(TC_CAP2, &bind, slots, 8,
                                                &info, why, sizeof(why));
        TC_CHECK("truncated capsule refuses", trunc);
        static uint8_t tail[64];
        bool appended = false;
        if (len + sizeof(tail) <= sizeof(bytes)) {
            static uint8_t longer[1 << 20];
            memcpy(longer, bytes, len);
            memset(longer + len, 0x5a, sizeof(tail));
            appended = tc_write_file(TC_CAP2, longer, len + sizeof(tail)) &&
                       !testcache_capsule_consume(TC_CAP2, &bind, slots, 8,
                                                  &info, why, sizeof(why));
        }
        TC_CHECK("appended garbage refuses", appended);
        TC_CHECK("missing capsule refuses",
                 !testcache_capsule_consume("test-tmp/tc_no_capsule.bin",
                                            &bind, slots, 8, &info, why, sizeof(why)));
    }
    TC_CHECK("tamper scratch removed",
             tc_shell("rm -f %s %s", TC_CAP, TC_CAP2));
    return failures;
}

/* Acceptance: the bindings are replay protection. A different
 * source/mutation/cas/graph, or a live env that drifted since the write,
 * refuses — while the same bindings minus the optional CAS still pass. */
static int tc_capsule_bindings(void)
{
    int failures = 0;
    static char names[7][64];
    static const char *ptrs[8];
    static enum zcl_test_proof_contract mixed[8];
    tc_cap_ptrs(names, ptrs, mixed);
    TC_CHECK("bindings fixture writes", write_batch_fixture());
    struct testcache_capsule_bindings bind;
    tc_cap_bindings(&bind);
    /* The baseline capsule must be written with the flag absent even when
     * the ambient runner exports ZCL_STRESS_TESTS=1; otherwise the later
     * set-to-1 drift leg drifts nothing and the consume wrongly accepts. */
    struct tc_envsave cap_st;
    tc_env_capture(&cap_st, "ZCL_STRESS_TESTS");
    unsetenv("ZCL_STRESS_TESTS");
    {
        struct testcache *tc = testcache_open(TC_FIX);
        bool written = false;
        if (tc) {
            static struct testcache_probe batch[8];
            written = testcache_probe_groups(tc, ptrs, mixed, 8, batch) &&
                      testcache_capsule_write(tc, TC_CAP, ptrs, mixed, 8,
                                              batch, &bind);
            testcache_close(tc);
        }
        TC_CHECK("bindings capsule writes", written);
    }
    static struct testcache_capsule_slot slots[8];
    struct testcache_capsule_info info;
    char why[64];
    {
        struct testcache_capsule_bindings drift = bind;
        drift.source_id[0] ^= 0x01;
        TC_CHECK("drifted source id refuses",
                 !testcache_capsule_consume(TC_CAP, &drift, slots, 8, &info,
                                            why, sizeof(why)));
    }
    {
        struct testcache_capsule_bindings drift = bind;
        drift.mutation_id[0] ^= 0x01;
        TC_CHECK("drifted mutation refuses",
                 !testcache_capsule_consume(TC_CAP, &drift, slots, 8, &info,
                                            why, sizeof(why)));
    }
    {
        struct testcache_capsule_bindings drift = bind;
        drift.source_cas[0] ^= 0x01;
        TC_CHECK("drifted source CAS refuses",
                 !testcache_capsule_consume(TC_CAP, &drift, slots, 8, &info,
                                            why, sizeof(why)));
    }
    {
        struct testcache_capsule_bindings drift = bind;
        drift.graph_root[0] ^= 0x01;
        TC_CHECK("drifted graph root refuses",
                 !testcache_capsule_consume(TC_CAP, &drift, slots, 8, &info,
                                            why, sizeof(why)));
    }
    {
        struct testcache_capsule_bindings drift = bind;
        drift.source_cas_present = false;
        TC_CHECK("dropped CAS presence refuses",
                 !testcache_capsule_consume(TC_CAP, &drift, slots, 8, &info,
                                            why, sizeof(why)));
    }
    {
        struct tc_envsave st;
        tc_env_capture(&st, "ZCL_STRESS_TESTS");
        setenv("ZCL_STRESS_TESTS", "1", 1);
        TC_CHECK("live env drift refuses",
                 !testcache_capsule_consume(TC_CAP, &bind, slots, 8, &info,
                                            why, sizeof(why)));
        tc_env_restore(&st, "ZCL_STRESS_TESTS");
    }
    {
        struct testcache_capsule_bindings bare;
        tc_cap_bindings(&bare);
        bare.source_cas_present = false;
        bare.graph_root_present = false;
        struct testcache *tc = testcache_open(TC_FIX);
        bool ok = false;
        if (tc) {
            static struct testcache_probe batch[8];
            ok = testcache_probe_groups(tc, ptrs, mixed, 8, batch) &&
                 testcache_capsule_write(tc, TC_CAP2, ptrs, mixed, 8,
                                         batch, &bare) &&
                 testcache_capsule_consume(TC_CAP2, &bare, slots, 8, &info,
                                           why, sizeof(why));
            testcache_close(tc);
        }
        TC_CHECK("optional bindings absent both sides still pass", ok);
    }
    TC_CHECK("bindings scratch removed",
             tc_shell("rm -f %s %s", TC_CAP, TC_CAP2));
    tc_env_restore(&cap_st, "ZCL_STRESS_TESTS");
    return failures;
}

/* The consumer maps capsule slots onto the selected set by name: exact
 * slots copy through, absent groups run (NO_HANDLE uncacheable), extra
 * slots are ignored, order never matters. */
static int tc_capsule_apply(void)
{
    int failures = 0;
    static char names[3][64];
    static const char *ptrs[3];
    for (int i = 0; i < 3; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
    }
    TC_CHECK("apply fixture writes", write_batch_fixture());
    static struct testcache_capsule_slot slots[3];
    {
        struct testcache *tc = testcache_open(TC_FIX);
        bool ok = tc != NULL;
        if (tc) {
            static struct testcache_probe batch[3];
            ok = testcache_probe_groups(tc, ptrs, NULL, 3, batch);
            for (int i = 0; ok && i < 3; i++) {
                snprintf(slots[i].name, sizeof(slots[i].name), "%s",
                         ptrs[i]);
                slots[i].probe = batch[i];
                if (strcmp(slots[i].name, ptrs[i]) != 0) ok = false;
            }
            testcache_close(tc);
        }
        TC_CHECK("apply slots probed", ok);
    }
    {
        static const char *want[2];
        static struct testcache_probe out[2];
        char w0[64], w1[64];
        tc_qname(3, w0);
        tc_qname(1, w1);
        want[0] = w0;
        want[1] = w1;
        testcache_capsule_apply(slots, 3, want, 2, out, TC_FIX);
        TC_CHECK("slots match by name regardless of order",
                 tc_capslot_equal(&slots[2].probe, &out[0]) &&
                 tc_capslot_equal(&slots[0].probe, &out[1]));
    }
    {
        static const char *want[2];
        static struct testcache_probe out[2];
        want[0] = names[0];
        want[1] = names[1];
        testcache_capsule_apply(slots, 3, want, 2, out, TC_FIX);
        TC_CHECK("extra slots ignored",
                 tc_capslot_equal(&slots[0].probe, &out[0]) &&
                 tc_capslot_equal(&slots[1].probe, &out[1]));
    }
    {
        static const char *want[2];
        static struct testcache_probe out[2];
        want[0] = names[0];
        want[1] = "test_demo_q09";
        testcache_capsule_apply(slots, 3, want, 2, out, TC_FIX);
        TC_CHECK("absent group runs instead of trusting",
                 tc_capslot_equal(&slots[0].probe, &out[0]) &&
                 !out[1].cacheable && !out[1].key_valid &&
                 out[1].code == TESTCACHE_R_NO_HANDLE);
    }
    return failures;
}

/* Phase RV: capsule revalidation. A consumed HIT authorizes a skip only
 * while its backing PASS record still verifies (magic/PASS/key-echo, the
 * same check a fresh probe performs). A capsule consumed after its store
 * vanished is structurally valid but must demote every HIT to MISS. */
static int tc_reverify_seed(const char **ptrs, struct testcache_probe *batch)
{
    int failures = 0;
    TC_CHECK("reverify fixture writes", write_batch_fixture());
    TC_CHECK("reverify store starts empty",
             tc_shell("rm -rf %s", TC_STORE) &&
             mkdir(TC_STORE, 0755) == 0 &&
             setenv("ZCL_TESTCACHE_STORE_ROOT", TC_STORE, 1) == 0);
    {
        struct testcache *tc = testcache_open(TC_FIX);
        bool ok = tc != NULL;
        if (tc) {
            int i = 0;
            ok = testcache_probe_groups(tc, ptrs, NULL, 2, batch);
            for (i = 0; ok && i < 2; i++)
                if (batch[i].cacheable) testcache_store_pass(tc, batch[i].key);
            ok = ok && testcache_probe_groups(tc, ptrs, NULL, 2, batch);
            testcache_close(tc);
        }
        TC_CHECK("reverify batch hits its stored PASSes",
                 ok && batch[0].hit && batch[1].hit);
    }
    return failures;
}

static int tc_reverify_backed(const struct testcache_capsule_slot *slots,
                              const char **want)
{
    int failures = 0;
    static struct testcache_probe out[2];
    testcache_capsule_apply(slots, 2, want, 2, out, TC_STORE);
    TC_CHECK("backed HITs still hit",
             out[0].hit && out[1].hit &&
             tc_capslot_equal(&slots[0].probe, &out[0]));
    return failures;
}

static int tc_reverify_unbacked(const struct testcache_capsule_slot *slots,
                                const struct testcache_probe *batch,
                                const char **want)
{
    int failures = 0;
    static struct testcache_probe out[2];
    TC_CHECK("backing store removed",
             tc_shell("rm -rf %s", TC_STORE));
    testcache_capsule_apply(slots, 2, want, 2, out, TC_STORE);
    TC_CHECK("unbacked HITs demote, flags cleared",
             !out[0].hit && !out[1].hit &&
             !out[0].hit_flaky && !out[1].hit_flaky);
    TC_CHECK("demoted slots keep identity, still runnable",
             out[0].cacheable && out[1].cacheable &&
             out[0].key_valid && out[1].key_valid &&
             memcmp(out[0].key, batch[0].key, 32) == 0 &&
             memcmp(out[1].key, batch[1].key, 32) == 0);
    return failures;
}

static int tc_capsule_reverify(void)
{
    int failures = 0;
    static char names[2][64];
    static const char *ptrs[2];
    static struct testcache_probe batch[2];
    static struct testcache_capsule_slot slots[2];
    static const char *want[2];
    for (int i = 0; i < 2; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
        want[i] = names[i];
        snprintf(slots[i].name, sizeof(slots[i].name), "%s", ptrs[i]);
    }
    failures += tc_reverify_seed(ptrs, batch);
    for (int i = 0; i < 2; i++)
        slots[i].probe = batch[i];
    failures += tc_reverify_backed(slots, want);
    failures += tc_reverify_unbacked(slots, batch, want);
    unsetenv("ZCL_TESTCACHE_STORE_ROOT");
    return failures;
}

/* Phase LV: live-key revalidation. A consumed HIT keeps its skip only
 * while live bytes reproduce the slot key. Batch fixture seeded, slots
 * minted from the live batch: unchanged inputs keep both HITs; an
 * in-closure edit of exactly one group (depfile mtimes refreshed, so no
 * GRAPH_STALE refusal) demotes that slot to a MISS carrying the NEW live
 * key while the untouched slot still HITs; a NULL handle demotes all. */
static int tc_live_keep_on_unchanged(const struct testcache_capsule_slot *slots,
                                     const char **want)
{
    int failures = 0;
    static struct testcache_probe out[2];
    struct testcache *tc = testcache_open(TC_FIX);
    TC_CHECK("live handle opens", tc != NULL);
    if (tc) {
        testcache_capsule_apply(slots, 2, want, 2, out, TC_STORE);
        testcache_capsule_revalidate(tc, want, out, 2);
        testcache_close(tc);
    }
    TC_CHECK("unchanged inputs keep both HITs",
             out[0].hit && out[1].hit &&
             tc_capslot_equal(&slots[0].probe, &out[0]) &&
             tc_capslot_equal(&slots[1].probe, &out[1]));
    return failures;
}

static int tc_live_demote_null(const struct testcache_capsule_slot *slots,
                               const char **want)
{
    int failures = 0;
    static struct testcache_probe out[2];
    testcache_capsule_apply(slots, 2, want, 2, out, TC_STORE);
    TC_CHECK("backed HITs present before null revalidation",
             out[0].hit && out[1].hit);
    testcache_capsule_revalidate(NULL, want, out, 2);
    TC_CHECK("NULL handle demotes every HIT (fail closed)",
             !out[0].hit && !out[1].hit);
    return failures;
}

static int tc_live_demote_on_edit(const struct testcache_capsule_slot *slots,
                                  const char **want)
{
    int failures = 0;
    static struct testcache_probe out[2];
    static struct testcache_probe expect;
    TC_CHECK("single-group closure edit writes",
             tc_write_q_source(1, " + 1000") && write_batch_depfiles());
    {
        struct testcache *tc = testcache_open(TC_FIX);
        bool edited_miss = false;
        if (tc) {
            testcache_probe_group(tc, want[0], &expect);
            edited_miss = expect.cacheable && !expect.hit &&
                          expect.key_valid &&
                          memcmp(expect.key, slots[0].probe.key, 32) != 0;
            testcache_capsule_apply(slots, 2, want, 2, out, TC_STORE);
            testcache_capsule_revalidate(tc, want, out, 2);
            testcache_close(tc);
        }
        TC_CHECK("edited group demotes to a MISS on the new live key",
                 edited_miss && out[0].cacheable && !out[0].hit &&
                 out[0].key_valid &&
                 memcmp(out[0].key, expect.key, 32) == 0);
        TC_CHECK("untouched group still HITs its slot",
                 out[1].hit && tc_capslot_equal(&slots[1].probe, &out[1]));
    }
    return failures;
}

static int tc_capsule_live_revalidate(void)
{
    int failures = 0;
    static char names[2][64];
    static const char *ptrs[2];
    static struct testcache_probe batch[2];
    static struct testcache_capsule_slot slots[2];
    static const char *want[2];
    for (int i = 0; i < 2; i++) {
        tc_qname(i + 1, names[i]);
        ptrs[i] = names[i];
        want[i] = names[i];
        snprintf(slots[i].name, sizeof(slots[i].name), "%s", ptrs[i]);
    }
    failures += tc_reverify_seed(ptrs, batch);
    for (int i = 0; i < 2; i++)
        slots[i].probe = batch[i];
    failures += tc_live_keep_on_unchanged(slots, want);
    failures += tc_live_demote_null(slots, want);
    failures += tc_live_demote_on_edit(slots, want);
    unsetenv("ZCL_TESTCACHE_STORE_ROOT");
    return failures;
}

static int tc_non_test_controls_stable(void)
{
    int failures = 0;
    const char *const controls[] = { "ZCL_LINT_TU_CACHE", "ZCL_TEST_TMPROOT",
                                     "ZCL_TEST_TMPFS_ACTIVE" };
    for (size_t i = 0; i < sizeof(controls) / sizeof(controls[0]); i++) {
        struct tc_envsave caller;
        uint8_t keys[2][32] = {{0}};
        bool valid[2] = {false, false};
        tc_env_capture(&caller, controls[i]);
        for (size_t value = 0; value < 2; value++) {
            TC_CHECK("set non-test control",
                     setenv(controls[i], value ? "1" : "0", 1) == 0);
            struct testcache *tc = testcache_open(TC_FIX);
            TC_CHECK("non-test control fixture opens", tc != NULL);
            if (tc) {
                struct testcache_probe p;
                testcache_probe_group(tc, "test_demo_entry", &p);
                valid[value] = p.cacheable && p.key_valid;
                memcpy(keys[value], p.key, 32);
                testcache_close(tc);
            }
        }
        TC_CHECK("non-test control does not globally bust closure keys",
                 valid[0] && valid[1] &&
                 memcmp(keys[0], keys[1], 32) == 0);
        tc_env_restore(&caller, controls[i]);
    }
    return failures;
}

static int tc_missing_graph_activated(struct testcache *tc)
{
    int failures = 0;
    struct testcache_probe p;
    testcache_probe_group_proof(tc, "test_demo_entry",
                               ZCL_TEST_PROOF_STRESS, &p);
    TC_CHECK("activated proof with missing graph has no reusable key",
             !p.key_valid && !p.cacheable && !p.hit &&
             p.code == TESTCACHE_R_NO_INCLUDE_GRAPH);
    return failures;
}

static int tc_observation_forged(const uint8_t key[32], const uint8_t pass[32])
{
    int failures = 0;
    char why[96];
    size_t ineligible = 0;
    uint8_t forged[32], roots[2][32];
    struct zcl_dev_verdict_leaf_v1 bad = {0};
    memcpy(bad.key, key, 32);
    memcpy(bad.group, "test_demo_entry", sizeof("test_demo_entry"));
    bad.group_len = sizeof("test_demo_entry") - 1;
    bad.verdict = ZCL_DEV_VERDICT_LEAF_FAIL;
    bad.observed_unix = (uint64_t)time(NULL);
    bad.log_seq = 1;
    bool forged_ok = zcl_dev_verdict_leaf_sign(&bad, why, sizeof(why));
    bad.signature[0] ^= 1u;
    forged_ok = forged_ok && zcl_dev_verdict_leaf_root(&bad, forged,
        why, sizeof(why));
    uint8_t wire[ZCL_DEV_VERDICT_LEAF_WIRE_BYTES];
    forged_ok = forged_ok && zcl_dev_verdict_leaf_serialize(&bad,
        wire, why, sizeof(why)) &&
        vcs_object_put_addressed(TC_FIX, forged, wire, sizeof(wire));
    TC_CHECK("forged signed-wire fixture persists separately", forged_ok);
    if (forged_ok) {
        memcpy(roots[0], pass, 32);
        memcpy(roots[1], forged, 32);
        TC_CHECK("forged FAIL has no veto authority",
            zcl_dev_observation_admit(TC_FIX, key, "test_demo_entry",
                (const uint8_t (*)[32])roots, 2, &ineligible,
                why, sizeof(why)) == ZCL_DEV_OBSERVATION_PASS &&
                ineligible == 1);
        TC_CHECK("receiver-known forged FAIL has no veto authority",
            zcl_dev_observation_admit_known(TC_FIX, key, "test_demo_entry",
                (const uint8_t (*)[32])pass, 1,
                (const uint8_t (*)[32])forged, 1, &ineligible,
                why, sizeof(why)) == ZCL_DEV_OBSERVATION_PASS &&
                ineligible == 1);
    }
    return failures;
}

static int tc_observation_conflict(const uint8_t key[32], const uint8_t pass[32])
{
    int failures = 0;
    char why[96];
    size_t ineligible = 0;
    uint8_t fail[32], roots[2][32], absent[32] = {0};
    memcpy(roots[0], pass, 32);
    bool made_fail = zcl_dev_observation_record(TC_FIX, key,
        "test_demo_entry", ZCL_DEV_VERDICT_LEAF_FAIL, 19,
        fail, why, sizeof(why));
    TC_CHECK("real FAIL has a distinct durable root", made_fail &&
             memcmp(pass, fail, 32) != 0);
    if (made_fail) {
        memcpy(roots[1], fail, 32);
        TC_CHECK("eligible PASS and FAIL coexist and refuse",
            zcl_dev_observation_admit(TC_FIX, key, "test_demo_entry",
                (const uint8_t (*)[32])roots, 2, &ineligible,
                why, sizeof(why)) == ZCL_DEV_OBSERVATION_CONFLICT &&
                strcmp(why, "proof_observation_conflict") == 0);
        TC_CHECK("omitted receiver-known FAIL still refuses",
            zcl_dev_observation_admit_known(TC_FIX, key, "test_demo_entry",
                (const uint8_t (*)[32])pass, 1,
                (const uint8_t (*)[32])fail, 1, &ineligible,
                why, sizeof(why)) == ZCL_DEV_OBSERVATION_CONFLICT &&
                strcmp(why, "proof_observation_conflict") == 0);
    }
    memcpy(roots[1], absent, 32);
    TC_CHECK("missing required root refuses even beside PASS",
        zcl_dev_observation_admit(TC_FIX, key, "test_demo_entry",
            (const uint8_t (*)[32])roots, 2, &ineligible,
            why, sizeof(why)) == ZCL_DEV_OBSERVATION_MISSING &&
            strcmp(why, "observation_object_missing") == 0);
    uint8_t other_key[32];
    memcpy(other_key, key, 32);
    other_key[0] ^= 1u;
    TC_CHECK("changed input cannot reuse prior signed PASS",
        zcl_dev_observation_admit(TC_FIX, other_key, "test_demo_entry",
            (const uint8_t (*)[32])roots, 1, &ineligible,
            why, sizeof(why)) == ZCL_DEV_OBSERVATION_MISSING &&
            ineligible == 1);
    return failures;
}

static int tc_observation_cross_tree(const uint8_t key[32], const uint8_t pass[32])
{
    int failures = 0;
    char why[96];
    size_t ineligible = 0;
    struct testcache_probe p = {0};
    TC_CHECK("signed observation second candidate tree prepared",
        tc_shell("rm -rf %s && cp -rp %s %s && rm -rf %s/.zvcs %s/signing-state",
                 TC_FIX2, TC_FIX, TC_FIX2, TC_FIX2, TC_FIX2));
    struct testcache *tc = testcache_open(TC_FIX2);
    if (tc) {
        testcache_probe_group(tc, "test_demo_entry", &p);
        testcache_close(tc);
    }
    TC_CHECK("unchanged second candidate admits signed PASS",
        p.key_valid && memcmp(p.key, key, 32) == 0 &&
        zcl_dev_observation_admit(TC_FIX, p.key, "test_demo_entry",
            (const uint8_t (*)[32])pass, 1, &ineligible,
            why, sizeof(why)) == ZCL_DEV_OBSERVATION_PASS);
    bool edited = mk_write(TC_FIX2, "core/modules/net/include/net/tc.h", TC_H_B) &&
        mk_write(TC_FIX2, "build/obj/tc_top.d",
            "build/obj/tc_top.o: core/modules/net/src/tc_top.c "
            "core/modules/net/include/net/tc.h "
            "core/modules/net/include/net/tc_registry.def\n") &&
        mk_write(TC_FIX2, "build/obj/tc_mid.d",
            "build/obj/tc_mid.o: core/modules/net/src/tc_mid.c "
            "core/modules/net/include/net/tc.h\n") &&
        mk_write(TC_FIX2, "build/obj/tc_leaf.d",
            "build/obj/tc_leaf.o: core/modules/net/src/tc_leaf.c "
            "core/modules/net/include/net/tc.h\n") &&
        mk_write(TC_FIX2, "build/obj/tc_other.d",
            "build/obj/tc_other.o: core/modules/net/src/tc_other.c "
            "core/modules/net/include/net/tc.h\n");
    TC_CHECK("second candidate shared header changes", edited);
    memset(&p, 0, sizeof(p));
    tc = edited ? testcache_open(TC_FIX2) : NULL;
    if (tc) {
        testcache_probe_group(tc, "test_demo_entry", &p);
        testcache_close(tc);
    }
    TC_CHECK("changed shared input refuses signed PASS reuse",
        p.key_valid && memcmp(p.key, key, 32) != 0 &&
        zcl_dev_observation_admit(TC_FIX, p.key, "test_demo_entry",
            (const uint8_t (*)[32])pass, 1, &ineligible,
            why, sizeof(why)) == ZCL_DEV_OBSERVATION_MISSING &&
        ineligible == 1);
    TC_CHECK("signed observation second tree removed",
             tc_shell("rm -rf %s", TC_FIX2));
    return failures;
}

static int tc_observation_roundtrip(void)
{
    int failures = 0;
    struct tc_envsave saved;
    char state[4096], why[96];
    tc_env_capture(&saved, "XDG_STATE_HOME");
    bool ready = getcwd(state, sizeof(state)) != NULL;
    if (ready) {
        size_t used = strlen(state);
        int n = snprintf(state + used, sizeof(state) - used,
                         "/%s/signing-state", TC_FIX);
        ready = n > 0 && (size_t)n < sizeof(state) - used;
    }
    ready = ready && write_fixture(TC_LEAF_A, TC_OTHER_A, TC_H_A) &&
            mkdir(state, 0700) == 0 &&
            setenv("XDG_STATE_HOME", state, 1) == 0;
    TC_CHECK("observation fixture and private signer state ready", ready);
    struct testcache_probe p = {0};
    struct testcache *tc = ready ? testcache_open(TC_FIX) : NULL;
    if (tc) {
        testcache_probe_group(tc, "test_demo_entry", &p);
        testcache_close(tc);
    }
    TC_CHECK("observation starts with a complete actual input key",
             p.key_valid && p.cacheable);
    if (p.key_valid) {
        uint8_t pass[32];
        size_t ineligible = 0;
        bool made_pass = zcl_dev_observation_record(TC_FIX, p.key,
            "test_demo_entry", ZCL_DEV_VERDICT_LEAF_PASS, 17,
            pass, why, sizeof(why));
        TC_CHECK("fresh runner PASS is signed and stored by observation root",
                 made_pass);
        if (made_pass) {
            uint8_t roots[1][32];
            memcpy(roots[0], pass, 32);
            TC_CHECK("one eligible PASS admits its exact input",
                zcl_dev_observation_admit(TC_FIX, p.key, "test_demo_entry",
                    (const uint8_t (*)[32])roots, 1, &ineligible,
                    why, sizeof(why)) == ZCL_DEV_OBSERVATION_PASS &&
                ineligible == 0);
            failures += tc_observation_cross_tree(p.key, pass);
            failures += tc_observation_forged(p.key, pass);
            failures += tc_observation_conflict(p.key, pass);
        }
    }
    tc_env_restore(&saved, "XDG_STATE_HOME");
    return failures;
}

static int tc_unadmissible_group(struct testcache *tc)
{
    int failures = 0;
    char long_name[160];
    memset(long_name, 'a', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = 0;
    struct testcache_probe p;
    testcache_probe_group(tc, long_name, &p);
    TC_CHECK("group too long for signed leaf has no reusable key",
             !p.key_valid && !p.cacheable && !p.hit &&
             p.code == TESTCACHE_R_GROUP_UNADMISSIBLE);
    /* test_acme_worker used to ride along here as a denylist pin; off the
     * denylist it resolves nothing in this fixture, and the real-tree rail
     * pin in tc_rail_pin_bindable owns its bound-or-refused contract. */
    return failures;
}

/* Whole-link and operator-artifact groups. Their verdicts follow a built
 * binary, a repo script, or a snapshot the forward closure does not hash. */
/* Whole-link and operator-artifact groups the denylist still owns: their
 * exec target is invisible to the rail (a derived path, a repo script, or a
 * delegated tools/ helper), or their verdict reads something no artifact
 * hash can bound. Rail-visible build/bin execs are bound by the key instead
 * and are pinned in tc_exec_rail_real_tree. */
static bool tc_external_exec_denied(void)
{
    static const char *const names[] = {
        "test_anchor_peers",
        "test_dev_orient",
        "test_rpc",
        "rpc",
        "test_export_snapshot",
        "export_snapshot",
        "test_fastobj_carrier",
        /* Restored holes: exec through code the rail does not scan. */
        "test_freebsd_sh",
        "test_mesh_terminal_worker",
        "test_metaverse_agent_broker",
        "test_onion_pair_watch_live",
        "onion_pair_watch_live",
        "test_p2_invariant_check",
        "p2_invariant_check",
        "test_sem_replay",
        "sem_replay",
        "test_mutation_harness",
        "mutation_harness",
        "test_jsonq",
        "jsonq",
        "test_resident_launch_contract",
        "test_self_folded_anchor_heavy",
        "self_folded_anchor_heavy",
        "test_sqlq",
        "sqlq",
        "test_zcode_add",
        "test_zcode_package_dev",
        "test_zcode_package_dev_shard_01",
        "test_zcode_verify",
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (!testcache_group_is_denylisted(names[i]))
            return false;
    return true;
}

static bool tc_acme_and_agent_policy(void)
{
    return file_contains("tests/harness/src/test_acme_worker.c",
                         "build/bin/z23-acme") &&
           testcache_group_is_denylisted("test_agent_copy_prove") &&
           tc_external_exec_denied();
}

static int tc_exec_detector_cases(void)
{
    int failures = 0;
    static const char *const yes[] = {
        "execve(", "execvp(", "execv(", "execlp(", "execl(",
        "fexecve(", "posix_spawnp(", "posix_spawn(", "popen(", "system(",
        "x;system(", "\"system(\";execve(", "'s';popen(",
        "\"escaped \\\" system( still literal\";fexecve("
    };
    static const char *const no[] = {
        "", "execve", "execv", "posix_spawn", "syste",
        "mysystem(", "_execve(", "9popen(", "Xfexecve(",
        "\"system(\"", "'popen('", "\"escaped \\\" execve( still literal\"",
        "\"unclosed execv(", "'unclosed system("
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(yes) / sizeof(yes[0]); i++)
        if (!testcache_test_exec_call(yes[i])) ok = false;
    for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++)
        if (testcache_test_exec_call(no[i])) ok = false;
    TC_CHECK("exec detector respects all tokens, boundaries and literals", ok);
    return failures;
}

/* ── The exec rail: probe-time refusal for out-of-closure execs ──────────
 *
 * The fixture half proves the scanner itself: a planted popen() of a
 * build/bin artifact in the group's ENTRY file flips the group from cacheable
 * to refused with the rail's named reason; the comment-only twin proves prose
 * never fires it; and the same signal planted in a library leaf — a closure
 * file the group does not author, the kind that lands in hundreds of closures
 * through the index's name-resolved static collisions — must NOT refuse. */
static int tc_exec_rail_fixture(void)
{
    int failures = 0;
    failures += tc_exec_detector_cases();
    TC_CHECK("entry-signal fixture writes",
             write_fixture_full(TC_TOP_EXEC, TC_LEAF_A, TC_OTHER_A, TC_H_A,
                                TC_DEF_A));
    struct testcache *tc = testcache_open(TC_FIX);
    TC_CHECK("entry-signal fixture opens", tc != NULL);
    if (tc) {
        struct testcache_probe p;
        testcache_probe_group(tc, "test_demo_entry", &p);
        TC_CHECK("planted build/bin popen in the entry file refuses caching",
                 !p.cacheable && !p.hit &&
                 p.code == TESTCACHE_R_EXTERNAL_INPUT);
        TC_CHECK("the refusal names the rail and the file",
                 strncmp(p.reason, "closure exec signal in ", 23) == 0 &&
                 strstr(p.reason, "tc_top.c") != NULL);
        testcache_close(tc);
    }
    TC_CHECK("passenger-signal fixture writes",
             write_fixture(TC_LEAF_EXEC, TC_OTHER_A, TC_H_A));
    tc = testcache_open(TC_FIX);
    TC_CHECK("passenger-signal fixture opens", tc != NULL);
    if (tc) {
        struct testcache_probe p;
        testcache_probe_group(tc, "test_demo_entry", &p);
        TC_CHECK("exec signal in a non-scanned closure file stays cacheable",
                 p.cacheable && p.code == TESTCACHE_R_OK);
        testcache_close(tc);
    }
    TC_CHECK("comment-signal fixture writes",
             write_fixture_full(TC_TOP_EXEC_COMMENTED, TC_LEAF_A, TC_OTHER_A,
                                TC_H_A, TC_DEF_A));
    tc = testcache_open(TC_FIX);
    TC_CHECK("comment-signal fixture opens", tc != NULL);
    if (tc) {
        struct testcache_probe p;
        testcache_probe_group(tc, "test_demo_entry", &p);
        TC_CHECK("exec signal in comments stays cacheable",
                 p.cacheable && p.code == TESTCACHE_R_OK);
        testcache_close(tc);
    }
    return failures;
}

/* The unbindable classes refuse even when a bindable artifact exists on
 * disk: a parameterized literal names no fixed bytes, and make reads the
 * Makefile. */
static int tc_exec_binding_refusals(void)
{
    int failures = 0;
    TC_CHECK("format-string fixture writes",
             write_fixture_full(TC_TOP_EXEC_FMT, TC_LEAF_A, TC_OTHER_A,
                                TC_H_A, TC_DEF_A));
    TC_CHECK("artifact replanted for the unbindable pins",
             mk_write(TC_FIX, "build/bin/frobnicate", "frobnicate v1\n"));
    struct testcache *tc = testcache_open(TC_FIX);
    TC_CHECK("format-string fixture opens", tc != NULL);
    if (tc) {
        struct testcache_probe p;
        testcache_probe_group(tc, "test_demo_entry", &p);
        TC_CHECK("a parameterized artifact literal refuses even when present",
                 !p.cacheable && !p.hit &&
                 p.code == TESTCACHE_R_EXTERNAL_INPUT);
        testcache_close(tc);
    }
    TC_CHECK("make-exec fixture writes",
             write_fixture_full(TC_TOP_EXEC_MAKE, TC_LEAF_A, TC_OTHER_A,
                                TC_H_A, TC_DEF_A));
    tc = testcache_open(TC_FIX);
    TC_CHECK("make-exec fixture opens", tc != NULL);
    if (tc) {
        struct testcache_probe p;
        testcache_probe_group(tc, "test_demo_entry", &p);
        TC_CHECK("a make exec refuses even with a bindable artifact present",
                 !p.cacheable && !p.hit &&
                 p.code == TESTCACHE_R_EXTERNAL_INPUT);
        TC_CHECK("unreviewed closure exec is not a known denylist omission",
                 !p.key_valid && !testcache_group_is_denylisted("test_demo_entry") &&
                 strstr(p.reason, "closure exec signal") != NULL);
        testcache_close(tc);
    }
    return failures;
}

/* Binding half of the exec rail: a build/bin literal names a tree artifact
 * whose bytes fully determine the exec'd child's behavior, so hashing those
 * bytes into the key is a SOUND substitute for refusal. An absent artifact
 * still refuses (fail closed) and an edited artifact must move the key. */
static int tc_exec_binding_fixture(void)
{
    int failures = 0;
    TC_CHECK("binding fixture writes",
             write_fixture_full(TC_TOP_EXEC, TC_LEAF_A, TC_OTHER_A, TC_H_A,
                                TC_DEF_A));
    TC_CHECK("artifact planted",
             mk_write(TC_FIX, "build/bin/frobnicate", "frobnicate v1\n"));
    struct testcache *tc = testcache_open(TC_FIX);
    TC_CHECK("binding fixture opens", tc != NULL);
    uint8_t key_v1[32];
    memset(key_v1, 0, sizeof(key_v1));
    if (tc) {
        struct testcache_probe p;
        testcache_probe_group(tc, "test_demo_entry", &p);
        TC_CHECK("a present exec artifact makes the group cacheable",
                 p.cacheable && p.key_valid && p.code == TESTCACHE_R_OK);
        TC_CHECK("the probe reports the binding",
                 strstr(p.reason, "exec artifacts bound") != NULL);
        if (p.key_valid)
            memcpy(key_v1, p.key, 32);
        testcache_close(tc);
    }
    TC_CHECK("artifact rewritten with different bytes",
             mk_write(TC_FIX, "build/bin/frobnicate", "frobnicate v2\n"));
    tc = testcache_open(TC_FIX);
    TC_CHECK("binding fixture reopens", tc != NULL);
    if (tc) {
        struct testcache_probe p;
        testcache_probe_group(tc, "test_demo_entry", &p);
        TC_CHECK("an edited artifact stays cacheable",
                 p.cacheable && p.key_valid);
        TC_CHECK("an edited artifact moves the key",
                 p.key_valid && memcmp(key_v1, p.key, 32) != 0);
        testcache_close(tc);
    }
    char victim[4096];
    snprintf(victim, sizeof(victim), "%s/build/bin/frobnicate", TC_FIX);
    TC_CHECK("artifact removed", remove(victim) == 0);
    tc = testcache_open(TC_FIX);
    TC_CHECK("binding fixture reopens after removal", tc != NULL);
    if (tc) {
        struct testcache_probe p;
        testcache_probe_group(tc, "test_demo_entry", &p);
        TC_CHECK("an absent exec artifact refuses caching",
                 !p.cacheable && !p.hit &&
                 p.code == TESTCACHE_R_EXTERNAL_INPUT);
        TC_CHECK("missing bound artifact is not a known denylist omission",
                 !p.key_valid && !testcache_group_is_denylisted("test_demo_entry") &&
                 strstr(p.reason, "exec artifact") != NULL);
        testcache_close(tc);
    }
    failures += tc_exec_binding_refusals();
    return failures;
}


static const char *const tc_rail_refused_groups[] = {
    "test_agent_test",       /* system() runs tools/agent_test_runner.sh */
    "test_build_profile",    /* popen() runs make print-build-flags */
    "test_cli_render",       /* rail: execs make (whole tree is the input) */
    "test_code_impact",      /* popen() runs tools/agent_fast_ci.sh */
    "test_codeindex",        /* execs make */
    "test_codeindex_incremental", /* popen()s two tools/ scripts */
    "test_dev_proof_signer", /* rail: self re-exec of the test image */
    "test_p2_invariant_check", /* zcl_spawn_* exec of the checker: denylist */
    "test_sem_replay",       /* denylist: zcl_spawn of make; fixture execvp( is source text */
    "test_mutation_harness", /* denylist: zcl_mut_spawn of the compiler; fixture execvp( */
    "test_test_group_selector", /* popen() re-execs the test image */
    "test_test_group_selector_shard_01",
    "test_test_group_selector_shard_02",
    "test_test_group_selector_shard_03",
    "test_test_group_selector_shard_04",
    "test_verify_receiver",  /* execve()s argv[0]: the test image */
    "test_zcode_swarm_net",  /* shard workers self re-exec the test image */
    "test_zcode_swarm_net_shard_01",
    "test_zcode_swarm_net_shard_02",
    "test_zcode_swarm_net_shard_03",
    "test_zcode_swarm_net_shard_04",
    "test_zcode_swarm_net_shard_05",
};

/* The real-tree rail pins, refused class: denylisted groups and refuse-class
 * signals must probe TESTCACHE_R_EXTERNAL_INPUT whether the refuse came from
 * the reviewed denylist or from the rail spotting the exec on its own — so a
 * later denylist entry for the same group strengthens this test instead of
 * breaking it. */
static int tc_rail_pin_refused(const struct testcache_probe *probes)
{
    int failures = 0;
    for (size_t i = 0;
         i < sizeof(tc_rail_refused_groups) / sizeof(tc_rail_refused_groups[0]); i++) {
        const struct testcache_probe p = probes[i];
        TC_CHECK("out-of-closure exec group never caches", !p.cacheable &&
                 !p.hit && p.code == TESTCACHE_R_EXTERNAL_INPUT);
        if (p.cacheable || p.code != TESTCACHE_R_EXTERNAL_INPUT)
            printf("  testcache: %s probed cacheable=%d code=%d (%s)\n",
                   tc_rail_refused_groups[i], p.cacheable, (int)p.code, p.reason);
    }
    return failures;
}

static const char *const tc_rail_bindable_groups[] = {
    "test_acme_worker",            /* binds z23-acme */
    "test_consensus_rule_sweep",   /* binds consensus_rule_sweep */
    "test_engine",                 /* binds z23-lint (check-no-api-keys) */
    "test_fleet_board_bridge",     /* binds fleet-board-bridge */
    "test_fleet_gateway",          /* binds z23-fleet-gateway + zclassic23 */
    "test_process_group_exec",     /* binds build/bin/process-group-exec */
    "test_terminal_worker_sandbox", /* binds fbsh */
};

/* build/bin-literal groups: cacheable with the artifact bound when the
 * binary exists, refused when it does not. Both outcomes prove the rail
 * fired; a plain cacheable probe with no binding reported is the bug. */
static int tc_rail_pin_bindable(const struct testcache_probe *probes)
{
    int failures = 0;
    for (size_t i = 0;
         i < sizeof(tc_rail_bindable_groups) / sizeof(tc_rail_bindable_groups[0]); i++) {
        const struct testcache_probe p = probes[i];
        bool refused_absent = !p.cacheable && !p.hit &&
                              p.code == TESTCACHE_R_EXTERNAL_INPUT;
        bool bound = p.cacheable && p.key_valid &&
                     strstr(p.reason, "exec artifacts bound") != NULL;
        TC_CHECK("build/bin exec group is bound or refused", refused_absent ||
                 bound);
        if (!refused_absent && !bound)
            printf("  testcache: %s probed cacheable=%d code=%d (%s)\n",
                   tc_rail_bindable_groups[i], p.cacheable, (int)p.code, p.reason);
    }
    return failures;
}

static const char *const tc_rail_unresolved_groups[] = {
    "test_make_lint_gates_shard_01",
    "test_make_lint_gates_shard_02",
    "test_make_lint_gates_shard_03",
    "test_make_lint_gates_shard_04",
    "test_make_lint_gates_shard_05",
    "test_make_lint_gates_shard_06",
    "test_make_lint_gates_shard_07",
    "test_make_lint_gates_shard_08",
};

static const char *const tc_rail_spelled_groups[] = {
    "test_fleet_gateway_shard_01",
    "test_fleet_gateway_shard_02",
    "test_fleet_gateway_shard_03",
    "test_fleet_gateway_shard_04",
    "test_fleet_gateway_shard_05",
    "test_fleet_gateway_shard_06",
};

/* The macro-generated make_lint_gates shards resolve no entry symbol in the
 * code index, so they can never mint a key at all — the sound outcome, but
 * through a different code than the rail's refusals. Pin that they never
 * serve a verdict. The fleet_gateway shards spell their entry functions out,
 * so they resolve and must be cacheable. */
static int tc_rail_pin_unresolved(const struct testcache_probe *probes)
{
    const size_t spelled_start =
        sizeof(tc_rail_unresolved_groups) / sizeof(tc_rail_unresolved_groups[0]);
    int failures = 0;
    for (size_t i = 0; i < spelled_start; i++) {
        const struct testcache_probe p = probes[i];
        TC_CHECK("macro-generated shard never caches", !p.cacheable && !p.hit);
        if (p.cacheable || p.hit)
            printf("  testcache: %s probed cacheable=%d code=%d (%s)\n",
                   tc_rail_unresolved_groups[i], p.cacheable, (int)p.code, p.reason);
    }
    for (size_t i = 0;
         i < sizeof(tc_rail_spelled_groups) / sizeof(tc_rail_spelled_groups[0]); i++) {
        const struct testcache_probe p = probes[spelled_start + i];
        /* Resolves the entry symbol; whether it then mints a key or is
         * refused for the z23-flee exec artifact depends on build/bin. */
        bool resolved = p.code != TESTCACHE_R_ENTRY_UNRESOLVED;
        bool bound = p.cacheable && p.key_valid;
        bool refused_absent = !p.cacheable &&
                              p.code == TESTCACHE_R_EXTERNAL_INPUT;
        TC_CHECK("spelled-out shard entry resolves and is bound or refused",
                 resolved && (bound || refused_absent));
        if (!resolved || !(bound || refused_absent))
            printf("  testcache: %s probed cacheable=%d code=%d (%s)\n",
                   tc_rail_spelled_groups[i], p.cacheable, (int)p.code, p.reason);
    }
    return failures;
}

/* The real-tree half pins the class, not the mechanism. impact_composition
 * is a reviewed exception: its execs build fixture trees with host tools and
 * its build/bin literals are fixture paths and assertion needles, so it must
 * stay cacheable. */
static int tc_exec_rail_real_tree(void)
{
    int failures = 0;
    struct testcache *tc = testcache_open(NULL);
    TC_CHECK("real-tree handle opens for the exec rail", tc != NULL);
    if (!tc)
        return failures + 1;
    enum {
        BINDABLE_START =
            sizeof(tc_rail_refused_groups) / sizeof(tc_rail_refused_groups[0]),
        UNRESOLVED_START = BINDABLE_START +
            sizeof(tc_rail_bindable_groups) / sizeof(tc_rail_bindable_groups[0]),
        SPELLED_START = UNRESOLVED_START +
            sizeof(tc_rail_unresolved_groups) / sizeof(tc_rail_unresolved_groups[0]),
        IMPACT_GROUP = SPELLED_START +
            sizeof(tc_rail_spelled_groups) / sizeof(tc_rail_spelled_groups[0]),
        HKDF_GROUP,
        GROUP_COUNT,
    };
    const char *groups[GROUP_COUNT] = {
        [IMPACT_GROUP] = "test_impact_composition",
        [HKDF_GROUP] = "test_hkdf_sha256_rfc5869",
    };
    memcpy(groups, tc_rail_refused_groups, sizeof(tc_rail_refused_groups));
    memcpy(groups + BINDABLE_START, tc_rail_bindable_groups,
           sizeof(tc_rail_bindable_groups));
    memcpy(groups + UNRESOLVED_START, tc_rail_unresolved_groups,
           sizeof(tc_rail_unresolved_groups));
    memcpy(groups + SPELLED_START, tc_rail_spelled_groups,
           sizeof(tc_rail_spelled_groups));

    /* The immutable tree lets all slots share the harness include walk. */
    struct testcache_probe probes[GROUP_COUNT];
    bool probed = testcache_probe_groups(tc, groups, NULL, GROUP_COUNT, probes);
    TC_CHECK("real-tree exec rail batch succeeds", probed);
    if (probed) {
        failures += tc_rail_pin_refused(probes);
        failures += tc_rail_pin_bindable(probes + BINDABLE_START);
        failures += tc_rail_pin_unresolved(probes + UNRESOLVED_START);
        const struct testcache_probe impact = probes[IMPACT_GROUP];
        TC_CHECK("the reviewed fixture-construction exception stays cacheable",
                 impact.cacheable && impact.code == TESTCACHE_R_OK);
        const struct testcache_probe hkdf = probes[HKDF_GROUP];
        TC_CHECK("a plain in-tree unit group stays cacheable",
                 hkdf.cacheable && hkdf.code == TESTCACHE_R_OK);
    }
    testcache_close(tc);
    TC_CHECK("params-presence groups joined the denylist",
             testcache_group_is_denylisted("test_native_spend_proof") &&
             testcache_group_is_denylisted("test_params_fetch") &&
             testcache_group_is_denylisted("test_params_vk_embedded") &&
             testcache_group_is_denylisted("test_wallet_destruction_drill"));
    return failures;
}


/* ── Phase AI: testcache_group_action_inputs ─────────────────────────────
 *
 * A tiny call chain test_action_entry -> act_mid -> {act_leaf, act_fixture}
 * under its own header, PLUS a file named act_fixture_helper.c (the
 * path-shape fixture heuristic matches on basename), so the closure has both
 * an ordinary source file and a fixture-shaped one. */
static const char *TCA_TOP =
    "/* core/modules/act/src/act_top.c — action-input fixture entry. */\n"
    "#include \"act/act.h\"\n"
    "int test_action_entry(void)\n"
    "{\n"
    "    return act_mid();\n"
    "}\n";

static const char *TCA_MID =
    "/* core/modules/act/src/act_mid.c */\n"
    "#include \"act/act.h\"\n"
    "int act_mid(void)\n"
    "{\n"
    "    return act_leaf() + act_fixture_helper();\n"
    "}\n";

static const char *TCA_LEAF_A =
    "/* core/modules/act/src/act_leaf.c — pristine. */\n"
    "#include \"act/act.h\"\n"
    "int act_leaf(void)\n"
    "{\n"
    "    return 1;\n"
    "}\n";

static const char *TCA_LEAF_B =
    "/* core/modules/act/src/act_leaf.c — edited body. */\n"
    "#include \"act/act.h\"\n"
    "int act_leaf(void)\n"
    "{\n"
    "    return 2;\n"
    "}\n";

static const char *TCA_FIXTURE_A =
    "/* core/modules/act/src/act_fixture_helper.c — pristine. */\n"
    "#include \"act/act.h\"\n"
    "int act_fixture_helper(void)\n"
    "{\n"
    "    return 10;\n"
    "}\n";

static const char *TCA_FIXTURE_B =
    "/* core/modules/act/src/act_fixture_helper.c — edited body. */\n"
    "#include \"act/act.h\"\n"
    "int act_fixture_helper(void)\n"
    "{\n"
    "    return 20;\n"
    "}\n";

static const char *TCA_H =
    "/* core/modules/act/include/act/act.h */\n"
    "#ifndef ACT_H\n"
    "#define ACT_H\n"
    "int test_action_entry(void);\n"
    "int act_mid(void);\n"
    "int act_leaf(void);\n"
    "int act_fixture_helper(void);\n"
    "#endif\n";

static bool write_action_fixture(const char *root, const char *leaf,
                                 const char *fixture)
{
    return write_harness_sources(root) &&
           write_harness_depfiles(root) &&
           mk_write(root, "core/modules/act/src/act_top.c", TCA_TOP) &&
           mk_write(root, "core/modules/act/src/act_mid.c", TCA_MID) &&
           mk_write(root, "core/modules/act/src/act_leaf.c", leaf) &&
           mk_write(root, "core/modules/act/src/act_fixture_helper.c",
                    fixture) &&
           mk_write(root, "core/modules/act/include/act/act.h", TCA_H) &&
           mk_write(root, "build/obj/act_top.d",
                    "build/obj/act_top.o: core/modules/act/src/act_top.c "
                    "core/modules/act/include/act/act.h\n") &&
           mk_write(root, "build/obj/act_mid.d",
                    "build/obj/act_mid.o: core/modules/act/src/act_mid.c "
                    "core/modules/act/include/act/act.h\n") &&
           mk_write(root, "build/obj/act_leaf.d",
                    "build/obj/act_leaf.o: core/modules/act/src/act_leaf.c "
                    "core/modules/act/include/act/act.h\n") &&
           mk_write(root, "build/obj/act_fixture_helper.d",
                    "build/obj/act_fixture_helper.o: "
                    "core/modules/act/src/act_fixture_helper.c "
                    "core/modules/act/include/act/act.h\n");
}

/* Find the (repo-relative) closure entry for `path` and copy its SHA3;
 * returns false if not present (a hard failure for these tests, since every
 * path below is one the fixture deliberately puts in the closure). */
static bool tca_find(const struct testcache_action_inputs *in,
                     const char *path, uint8_t out[32])
{
    for (int i = 0; i < in->n_closure; i++)
        if (strcmp(in->closure[i].path, path) == 0) {
            memcpy(out, in->closure[i].sha3, 32);
            return true;
        }
    return false;
}

static const char *TCA_LEAF_PATH = "core/modules/act/src/act_leaf.c";
static const char *TCA_FIXTURE_PATH =
    "core/modules/act/src/act_fixture_helper.c";

/* Absolute-path variant of `rel`, resolved against the current working
 * directory (never a hostname, uid, or mtime). Two different absolute roots
 * pointing at byte-identical fixture trees is exactly the "two machines"
 * case testcache_group_action_inputs must be blind to. */
static bool tca_abs(const char *rel, char *out, size_t out_len)
{
    char cwd[3800];
    if (!getcwd(cwd, sizeof(cwd)))
        return false;
    int w = snprintf(out, out_len, "%s/%s", cwd, rel);
    return w > 0 && (size_t)w < out_len;
}

/* Property 1: two different ABSOLUTE repo roots holding byte-identical
 * fixture trees give byte-identical action inputs (no absolute path,
 * hostname, uid, or mtime leaks into the result). */
/* true iff every closure entry (path, sha3, generated, fixture) matches
 * pairwise between a and b. Split out of tca_dual_root purely to keep that
 * function's own decision count under the complexity cap. */
static bool tca_closure_equal(const struct testcache_action_inputs *a,
                              const struct testcache_action_inputs *b)
{
    if (a->n_closure != b->n_closure)
        return false;
    for (int i = 0; i < a->n_closure; i++) {
        if (strcmp(a->closure[i].path, b->closure[i].path) != 0)
            return false;
        if (memcmp(a->closure[i].sha3, b->closure[i].sha3, 32) != 0)
            return false;
        if (a->closure[i].generated != b->closure[i].generated)
            return false;
        if (a->closure[i].fixture != b->closure[i].fixture)
            return false;
    }
    return true;
}

/* Open root, run testcache_group_action_inputs("test_action_entry", ...)
 * through it, and close it. Split out of tca_dual_root purely to keep that
 * function's own decision count under the complexity cap. */
static bool tca_open_and_probe(const char *root,
                               struct testcache_action_inputs *out)
{
    struct testcache *tc = testcache_open(root);
    if (!tc)
        return false;
    bool ok = testcache_group_action_inputs(tc, "test_action_entry", out);
    testcache_close(tc);
    return ok;
}

static int tca_dual_root(void)
{
    int failures = 0;
    char abs_a[3900], abs_b[3900];
    TC_CHECK("action fixture A writes",
             write_action_fixture(TC_AFIX, TCA_LEAF_A, TCA_FIXTURE_A));
    TC_CHECK("action fixture B writes",
             write_action_fixture(TC_AFIX2, TCA_LEAF_A, TCA_FIXTURE_A));
    TC_CHECK("resolve absolute root A", tca_abs(TC_AFIX, abs_a, sizeof(abs_a)));
    TC_CHECK("resolve absolute root B",
             tca_abs(TC_AFIX2, abs_b, sizeof(abs_b)));
    TC_CHECK("the two absolute roots are literally different strings",
             strcmp(abs_a, abs_b) != 0);

    static struct testcache_action_inputs in_a, in_b;
    bool ok_a = tca_open_and_probe(abs_a, &in_a);
    bool ok_b = tca_open_and_probe(abs_b, &in_b);
    TC_CHECK("action inputs succeed from an absolute root A", ok_a);
    TC_CHECK("action inputs succeed from an absolute root B", ok_b);
    bool both_ok = ok_a && ok_b;
    TC_CHECK("same closure size at two absolute roots",
             both_ok && in_a.n_closure == in_b.n_closure && in_a.n_closure > 0);
    TC_CHECK("closure entries identical across absolute roots",
             both_ok && tca_closure_equal(&in_a, &in_b));
    TC_CHECK("toolkey identical across absolute roots",
             both_ok && strcmp(in_a.toolkey, in_b.toolkey) == 0);
    TC_CHECK("harness root identical across absolute roots",
             both_ok && in_a.harness_root_valid == in_b.harness_root_valid &&
                 memcmp(in_a.harness_root, in_b.harness_root, 32) == 0);
    TC_CHECK("fixtures root identical across absolute roots",
             both_ok && in_a.n_fixture_paths == in_b.n_fixture_paths &&
                 memcmp(in_a.fixtures_root, in_b.fixtures_root, 32) == 0);
    TC_CHECK("policy root identical across absolute roots",
             both_ok && in_a.denylisted == in_b.denylisted &&
                 memcmp(in_a.policy_root, in_b.policy_root, 32) == 0);
    TC_CHECK("env pairs identical across absolute roots (env is process-"
             "global, not root-derived)",
             both_ok && in_a.n_env == in_b.n_env);
    return failures;
}

/* Property 2: editing a file IN the closure changes exactly that entry's
 * SHA3, and nothing else about the closure set. */
static int tca_edit_closure_file(void)
{
    int failures = 0;
    TC_CHECK("action fixture (leaf A) writes",
             write_action_fixture(TC_AFIX, TCA_LEAF_A, TCA_FIXTURE_A));
    static struct testcache_action_inputs before;
    bool ok_before = tca_open_and_probe(TC_AFIX, &before);
    TC_CHECK("action inputs succeed before the edit", ok_before);

    TC_CHECK("action fixture (leaf B) writes",
             write_action_fixture(TC_AFIX, TCA_LEAF_B, TCA_FIXTURE_A));
    static struct testcache_action_inputs after;
    bool ok_after = tca_open_and_probe(TC_AFIX, &after);
    TC_CHECK("action inputs succeed after the edit", ok_after);
    TC_CHECK("closure size unchanged by the edit",
             ok_before && ok_after && before.n_closure == after.n_closure);

    uint8_t leaf_before[32], leaf_after[32];
    uint8_t fixture_before[32], fixture_after[32];
    bool found = ok_before && ok_after &&
                 tca_find(&before, TCA_LEAF_PATH, leaf_before) &&
                 tca_find(&after, TCA_LEAF_PATH, leaf_after) &&
                 tca_find(&before, TCA_FIXTURE_PATH, fixture_before) &&
                 tca_find(&after, TCA_FIXTURE_PATH, fixture_after);
    TC_CHECK("both closure paths found before and after", found);
    TC_CHECK("editing act_leaf.c changes ITS closure entry's SHA3",
             found && memcmp(leaf_before, leaf_after, 32) != 0);
    TC_CHECK("editing act_leaf.c leaves act_fixture_helper.c's SHA3 alone",
             found &&
                 memcmp(fixture_before, fixture_after, 32) == 0);
    TC_CHECK("editing act_leaf.c (not fixture-shaped) leaves fixtures_root "
             "unchanged",
             ok_before && ok_after &&
                 memcmp(before.fixtures_root, after.fixtures_root, 32) == 0);
    return failures;
}

/* Property 3: editing the fixture-shaped file changes fixtures_root (and
 * that file's own closure entry) but nothing else. */
static int tca_edit_fixture_file(void)
{
    int failures = 0;
    TC_CHECK("action fixture (fixture A) writes",
             write_action_fixture(TC_AFIX, TCA_LEAF_A, TCA_FIXTURE_A));
    static struct testcache_action_inputs before;
    bool ok_before = tca_open_and_probe(TC_AFIX, &before);
    bool fixture_path_flagged = false;
    if (ok_before)
        for (int i = 0; i < before.n_closure; i++)
            if (strcmp(before.closure[i].path, TCA_FIXTURE_PATH) == 0)
                fixture_path_flagged = before.closure[i].fixture;
    TC_CHECK("act_fixture_helper.c is classified as a fixture path",
             ok_before && fixture_path_flagged);
    TC_CHECK("fixtures_root covers at least the one fixture path",
             ok_before && before.n_fixture_paths >= 1);

    TC_CHECK("action fixture (fixture B) writes",
             write_action_fixture(TC_AFIX, TCA_LEAF_A, TCA_FIXTURE_B));
    static struct testcache_action_inputs after;
    bool ok_after = tca_open_and_probe(TC_AFIX, &after);
    TC_CHECK("action inputs succeed after the fixture edit", ok_after);
    TC_CHECK("editing act_fixture_helper.c changes fixtures_root",
             ok_before && ok_after &&
                 memcmp(before.fixtures_root, after.fixtures_root, 32) != 0);

    uint8_t leaf_before[32], leaf_after[32];
    bool found = ok_before && ok_after &&
                 tca_find(&before, TCA_LEAF_PATH, leaf_before) &&
                 tca_find(&after, TCA_LEAF_PATH, leaf_after);
    TC_CHECK("act_leaf.c found before and after the fixture edit", found);
    TC_CHECK("editing act_fixture_helper.c leaves act_leaf.c's SHA3 alone",
             found && memcmp(leaf_before, leaf_after, 32) == 0);
    return failures;
}

/* Property 4: a non-allowlisted env var never moves the inputs; an
 * allowlisted (ZCL_-prefixed) one always does. */
static int tca_env_allowlist(void)
{
    int failures = 0;
    TC_CHECK("action fixture writes for env test",
             write_action_fixture(TC_AFIX, TCA_LEAF_A, TCA_FIXTURE_A));

    struct tc_envsave irrelevant_save, allowed_save;
    tc_env_capture(&irrelevant_save, "TESTCACHE_ACTION_IRRELEVANT_VAR");
    tc_env_capture(&allowed_save, "ZCL_TESTCACHE_ACTION_TEST_VAR");
    unsetenv("TESTCACHE_ACTION_IRRELEVANT_VAR");
    unsetenv("ZCL_TESTCACHE_ACTION_TEST_VAR");

    static struct testcache_action_inputs baseline;
    bool ok_baseline = false;
    ok_baseline = tca_open_and_probe(TC_AFIX, &baseline);
    TC_CHECK("baseline action inputs succeed", ok_baseline);

    setenv("TESTCACHE_ACTION_IRRELEVANT_VAR", "unrelated-value", 1);
    static struct testcache_action_inputs with_irrelevant;
    bool ok_irrelevant = false;
    ok_irrelevant = tca_open_and_probe(TC_AFIX, &with_irrelevant);
    TC_CHECK("a non-allowlisted env var does not change n_env",
             ok_baseline && ok_irrelevant &&
                 baseline.n_env == with_irrelevant.n_env);
    unsetenv("TESTCACHE_ACTION_IRRELEVANT_VAR");

    setenv("ZCL_TESTCACHE_ACTION_TEST_VAR", "allowlisted-value", 1);
    static struct testcache_action_inputs with_allowed;
    bool ok_allowed = false;
    ok_allowed = tca_open_and_probe(TC_AFIX, &with_allowed);
    TC_CHECK("an allowlisted (ZCL_-prefixed) env var increases n_env",
             ok_baseline && ok_allowed &&
                 with_allowed.n_env == baseline.n_env + 1);
    bool has_it = false;
    if (ok_allowed)
        for (int i = 0; i < with_allowed.n_env; i++)
            if (strcmp(with_allowed.env[i].text,
                       "ZCL_TESTCACHE_ACTION_TEST_VAR=allowlisted-value") == 0)
                has_it = true;
    TC_CHECK("the allowlisted pair appears verbatim in env[]", has_it);
    unsetenv("ZCL_TESTCACHE_ACTION_TEST_VAR");

    tc_env_restore(&irrelevant_save, "TESTCACHE_ACTION_IRRELEVANT_VAR");
    tc_env_restore(&allowed_save, "ZCL_TESTCACHE_ACTION_TEST_VAR");
    return failures;
}

/* Phase LX: a LOAD-FLAKY group's first-attempt excerpt. The ".first" log
 * dies with a proof's scratch root, so the runner copies a bounded excerpt
 * into its own output. Drive the real helper on a synthetic 200-line log:
 * the earliest failure lines are kept (capped), the tail is kept, an
 * over-long line is truncated without skewing line numbers, and a missing
 * file prints nothing. */
static bool tc_excerpt_write_log(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return false;
    for (int n = 1; n <= 200; n++) {
        if (n == 5) fputs("FAIL at shard.c:12 (ready == 1)\n", f);
        else if (n == 7) fputs("Assertion `seen' failed.\n", f);
        else if (n >= 10 && n < 40) fprintf(f, "noise FAIL %d\n", n);
        else if (n == 195) {
            for (int k = 0; k < 5000; k++) fputc('x', f);
            fputc('\n', f);
        } else if (n == 200) fputs("last line\n", f);
        else fprintf(f, "ok line %d\n", n);
    }
    return fclose(f) == 0;
}

static int tc_load_flaky_excerpt(void)
{
    int failures = 0;
    char log[96], cap[96];
    (void)snprintf(log, sizeof(log), "test-tmp/tc_excerpt.%ld.log",
                   (long)getpid());
    (void)snprintf(cap, sizeof(cap), "test-tmp/tc_excerpt.%ld.out",
                   (long)getpid());
    (void)mkdir("test-tmp", 0755);
    TC_CHECK("excerpt fixture log writes", tc_excerpt_write_log(log));
    FILE *out = fopen(cap, "w");
    size_t shown = out ? testcache_print_log_excerpt(out, log, "  first| ",
                                                     5, 10) : 0;
    if (out) fclose(out);
    TC_CHECK("excerpt prints max_marks failure lines, their context, and "
             "max_tail tail lines", shown == 21);
    TC_CHECK("the earliest failing assertion is named with its line number",
             file_contains(cap, "  first| L5: FAIL at shard.c:12 "
                                "(ready == 1)\n") &&
             file_contains(cap, "  first| L7: Assertion `seen' failed.\n"));
    TC_CHECK("failure lines past the max_marks cap are dropped",
             file_contains(cap, "  first| L12: noise FAIL 12\n") &&
             !file_contains(cap, "L13:") && !file_contains(cap, "L39:"));
    TC_CHECK("non-failure lines before the tail window are dropped unless "
             "they are context of a kept mark",
             file_contains(cap, "  first| L8: ok line 8\n") &&
             !file_contains(cap, "  first| L1: ok line 1\n") &&
             !file_contains(cap, "L190:"));
    TC_CHECK("the tail window is the last max_tail lines, numbered",
             file_contains(cap, "  first| L191: ok line 191\n") &&
             file_contains(cap, "  first| L200: last line\n"));
    char want[TESTCACHE_EXCERPT_LINE_MAX + 64];
    int w = snprintf(want, sizeof(want), "  first| L195: ");
    memset(want + w, 'x', TESTCACHE_EXCERPT_LINE_MAX);
    (void)snprintf(want + w + TESTCACHE_EXCERPT_LINE_MAX,
                   sizeof(want) - (size_t)w - TESTCACHE_EXCERPT_LINE_MAX,
                   " [truncated]\n");
    TC_CHECK("an over-long line is truncated and does not skew numbering",
             file_contains(cap, want));
    out = fopen(cap, "w");
    size_t none = out ? testcache_print_log_excerpt(out, "test-tmp/"
                                                    "tc_excerpt_missing.log",
                                                    "", 5, 10) : 1;
    if (out) fclose(out);
    TC_CHECK("a missing first-attempt log prints nothing", none == 0);
    TC_CHECK("the runner preserves an excerpt before every alone retry",
             file_contains("tests/harness/src/test_parallel.c",
                           "print_load_flaky_first_excerpt(name, first);") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "preserve_retry_first(g_groups[i].name, first_log, preserved_log);"));
    (void)unlink(log);
    (void)unlink(cap);
    return failures;
}

static bool tc_excerpt_agent_verify(const char *cap, const char *log)
{
    return tc_shell("make --no-print-directory agent-verify-evidence LOG=%s > %s", cap, log) &&
           file_contains(log, "  first| L11: --- evidence x.c:1 ---") &&
           file_contains(log, "deadline") &&
           file_contains(log, "  first| L14: --- end evidence ---");
}

static int tc_excerpt_large_evidence_case(const char *log, const char *cap)
{
    int failures = 0;
    FILE *ev = fopen(log, "w");
    if (ev) {
        fputs("FAIL at x.c:1\n--- evidence x.c:1 ---\nHEAD-BEGIN", ev);
        for (int i = 0; i < 1000; i++) fputc('x', ev);
        fputs("LONG-TAIL\n", ev);
        for (int i = 0; i < 100; i++) fprintf(ev, "note %d\n", i);
        fputs("TAIL-END\n--- end evidence ---\nFAIL at y.c:2\n"
              "--- evidence y.c:2 ---\nSECOND-BLOCK\n--- end evidence ---\n", ev);
        fputs("--- evidence z.c:3 ---\nOVERSIZE-HEAD", ev);
        for (int i = 0; i < 9000; i++) fputc('z', ev);
        fputs("OVERSIZE-TAIL\n--- end evidence ---\n", ev);
        for (int i = 0; i < 20; i++) fputs("ordinary\n", ev);
        fclose(ev);
    }
    FILE *out = fopen(cap, "w");
    if (out) {
        (void)testcache_print_log_excerpt(out, log, "  first| ", 5, 3);
        fclose(out);
    }
    TC_CHECK("long multi-line and multiple evidence frames survive excerpt",
             file_contains(cap, "HEAD-BEGIN") && file_contains(cap, "LONG-TAIL") &&
             file_contains(cap, "TAIL-END") && file_contains(cap, "SECOND-BLOCK"));
    TC_CHECK("overlong evidence lines retain their tail or explicitly refuse truncation",
             file_contains(cap, "OVERSIZE-TAIL") || file_contains(cap, "[truncated]"));
    TC_CHECK("agent verify keeps complete large prefixed frames",
             tc_shell("make --no-print-directory agent-verify-evidence LOG=%s > %s", cap, log) &&
             file_contains(log, "LONG-TAIL") && file_contains(log, "TAIL-END") &&
             file_contains(log, "SECOND-BLOCK") && file_contains(log, "--- end evidence ---"));
    return failures;
}

/* Flight-recorder evidence: see testcache_print_log_excerpt. */
static int tc_excerpt_evidence_case(void)
{
    int failures = 0;
    char log[96], cap[96];
    (void)snprintf(log, sizeof(log), "test-tmp/tc_evidence.%ld.log",
                   (long)getpid());
    (void)snprintf(cap, sizeof(cap), "test-tmp/tc_evidence.%ld.out",
                   (long)getpid());
    (void)mkdir("test-tmp", 0755);
    /* The flight-recorder block after a FAIL line is kept whole, though none
     * of its lines is a failure mark and none is in the tail window. */
    FILE *ev = fopen(log, "w");
    if (ev) {
        for (int n = 1; n <= 60; n++) {
            if (n == 10) fputs("FAIL at x.c:1 (a == b)\n", ev);
            else if (n == 11) fputs("--- evidence x.c:1 ---\n", ev);
            else if (n == 12) fputs("child exit=139 signal=11\n", ev);
            else if (n == 13) fputs("reply body: {\"why\":\"deadline\"}\n", ev);
            else if (n == 14) fputs("--- end evidence ---\n", ev);
            else fprintf(ev, "ok line %d\n", n);
        }
        fclose(ev);
    }
    FILE *out = fopen(cap, "w");
    size_t kept = out ? testcache_print_log_excerpt(out, log, "  first| ", 5,
                                                    3) : 0;
    if (out) fclose(out);
    TC_CHECK("an evidence block after a FAIL line is kept whole",
             kept > 0 &&
             file_contains(cap, "  first| L11: --- evidence x.c:1 ---\n") &&
             file_contains(cap, "  first| L12: child exit=139 signal=11\n") &&
             file_contains(cap, "deadline") &&
             file_contains(cap, "  first| L14: --- end evidence ---\n"));
    TC_CHECK("nothing past the evidence block or outside the tail is kept",
             !file_contains(cap, "L15:") && !file_contains(cap, "L30:"));
    TC_CHECK("agent verify retains the prefixed evidence excerpt",
             tc_excerpt_agent_verify(cap, log));
    failures += tc_excerpt_large_evidence_case(log, cap);
    (void)unlink(log);
    (void)unlink(cap);
    return failures;
}

/* A failure mark shows the diagnostic line just before it, and two marks that
 * sit close together print their shared context once, in order. */
static int tc_excerpt_context_case(void)
{
    int failures = 0;
    char log[96], cap[96];
    (void)snprintf(log, sizeof(log), "test-tmp/tc_ctx.%ld.log",
                   (long)getpid());
    (void)snprintf(cap, sizeof(cap), "test-tmp/tc_ctx.%ld.out",
                   (long)getpid());
    (void)mkdir("test-tmp", 0755);
    FILE *f = fopen(log, "w");
    TC_CHECK("context fixture log writes", f != NULL);
    if (f) {
        fputs("ok setup\n"
              "[lint-gate] blocker escape rcs: bad=1 (want 0)\n"
              "FAIL at a.c:3 (x == 1)\n"
              "FAIL at a.c:4 (y == 2)\n"
              "ok teardown\n", f);
        (void)fclose(f);
    }
    FILE *out = fopen(cap, "w");
    size_t shown = out ? testcache_print_log_excerpt(out, log, "", 5, 0) : 0;
    if (out) fclose(out);
    TC_CHECK("a failure mark shows the diagnostic line before it",
             file_contains(cap, "L2: [lint-gate] blocker escape rcs: bad=1 "
                                "(want 0)\n"));
    TC_CHECK("two close marks print their shared context once, in order",
             shown == 4 &&
             file_contains(cap, "L1: ok setup\nL2: [lint-gate]") &&
             file_contains(cap, "L3: FAIL at a.c:3 (x == 1)\n"
                                "L4: FAIL at a.c:4 (y == 2)\n") &&
             !file_contains(cap, "L5:"));
    (void)unlink(log);
    (void)unlink(cap);
    return failures;
}

static int tc_action_inputs_phase(void)
{
    int failures = 0;
    (void)tc_shell("rm -rf %s %s", TC_AFIX, TC_AFIX2);
    failures += tca_dual_root();
    failures += tca_edit_closure_file();
    failures += tca_edit_fixture_file();
    failures += tca_env_allowlist();
    (void)tc_shell("rm -rf %s %s", TC_AFIX, TC_AFIX2);
    return failures;
}

/* Output location is a control, while actual child inputs remain keyed. */
static int tc_observation_store_key_invariance(void)
{
    int failures = 0;
    struct tc_envsave saved;
    tc_env_capture(&saved, "ZCL_DEV_OBSERVATION_STORE");
    uint8_t key[32] = {0}, active_key[32] = {0};
    bool valid = false, active_valid = false;
    const char *const stores[] = {"/pair-a/observations", "/pair-b/observations"};
    for (size_t i = 0; i < 2; i++) {
        TC_CHECK("observation output control set",
                 setenv("ZCL_DEV_OBSERVATION_STORE", stores[i], 1) == 0);
        struct testcache *tc = testcache_open(TC_FIX);
        TC_CHECK("relocated observation probe opens", tc != NULL);
        if (tc) {
            struct testcache_probe ordinary, active;
            testcache_probe_group(tc, "test_demo_entry", &ordinary);
            testcache_probe_group_proof(tc, "test_demo_entry",
                                       ZCL_TEST_PROOF_STRESS, &active);
            TC_CHECK("relocated output has complete ordinary key", ordinary.key_valid);
            if (i == 0) {
                valid = ordinary.key_valid;
                memcpy(key, ordinary.key, sizeof(key));
                active_valid = active.key_valid;
                memcpy(active_key, active.key, sizeof(active_key));
            } else {
                TC_CHECK("different observation stores preserve input key",
                         valid && ordinary.key_valid &&
                         memcmp(key, ordinary.key, sizeof(key)) == 0);
                TC_CHECK("different observation stores preserve activated key",
                         active_valid && active.key_valid &&
                         memcmp(active_key, active.key, sizeof(active_key)) == 0);
            }
            TC_CHECK("activated contract remains a distinct complete input",
                     ordinary.key_valid && active.key_valid &&
                     memcmp(ordinary.key, active.key, sizeof(key)) != 0);
            testcache_close(tc);
        }
    }
    tc_env_restore(&saved, "ZCL_DEV_OBSERVATION_STORE");
    return failures;
}

static int testcache_retry_result_contracts(void)
{
    int failures = 0;
    TC_CHECK("fail-then-fail: a group that fails again alone stays FAIL and "
             "both attempt logs remain available",
             file_contains("tests/harness/src/test_parallel.c",
                           "run_group_exclusive(i, parent_pid, results, timeout_secs, verbose,") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "RETRY-FIRST-PRESERVED %s first_log=%s") &&
             !file_contains("tests/harness/src/test_parallel.c",
                            "unlink(preserved_log);"));
    TC_CHECK("fail-then-fail records flaky_first_wedged too, so the "
             "failed-groups report can still say a deadline kill was "
             "retried alone instead of reading like a plain FAIL/signal",
             file_contains("tests/harness/src/test_parallel.c",
                           "results[i].flaky_first_wedged = first_wedged;\n"
                           "        }\n"));
    TC_CHECK("still-UNOBSERVED or failed alone: the alone attempt's own "
             "result stands, the existing FAIL/UNOBSERVED accounting applies",
             file_contains("tests/harness/src/test_parallel.c",
                           "if (alone_pass && alone_unobserved == 0) {") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "results[i].load_unobserved = 1;") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "            }\n            continue;\n        }\n\n"
                           "        if (alone_pass) {"));
    return failures;
}

static int tc_phase_a_store_hit(uint8_t keyA[32], bool *have_out)
{
    int failures = 0;
    bool have_keyA = false;
    TC_CHECK("fixture writes", write_fixture(TC_LEAF_A, TC_OTHER_A, TC_H_A));
    {
        struct testcache *tc = testcache_open(TC_FIX);
        TC_CHECK("testcache_open succeeds", tc != NULL);
        if (tc) {
            failures += tc_unadmissible_group(tc);
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("entry is cacheable", p.cacheable);
            TC_CHECK("closure is the 5 reachable files "
                     "(top,mid,leaf,header,registry.def)",
                     p.n_closure == 5);
            TC_CHECK("fresh key is a MISS", p.cacheable && !p.hit);
            if (p.cacheable) { memcpy(keyA, p.key, 32); have_keyA = true; }

            testcache_store_pass(tc, p.key);

            struct testcache_probe p2;
            testcache_probe_group(tc, "test_demo_entry", &p2);
            TC_CHECK("same key HITS after store_pass", p2.cacheable && p2.hit);
            TC_CHECK("key is stable across identical probes",
                     have_keyA && memcmp(keyA, p2.key, 32) == 0);
            testcache_close(tc);
        }
    }
    *have_out = have_keyA;
    return failures;
}

static int tc_policy_mode_case(struct testcache *tc,
                               struct testcache_probe ordinary,
                               const enum zcl_test_proof_contract *modes,
                               const char *const *names,
                               struct testcache_probe *active, size_t i)
{
    int failures = 0;
    struct testcache_probe again;
                const char *name = NULL, *value = NULL;
                TC_CHECK("contract resolves exact child assignment",
                         zcl_test_proof_contract_environment(modes[i],
                                                            &name, &value) &&
                         name && value && strcmp(name, names[i]) == 0 &&
                         strcmp(value, "1") == 0);
                testcache_probe_group_proof(tc, "test_demo_entry", modes[i],
                                           &active[i]);
                TC_CHECK("activated bounded closure has identity but no reuse",
                         active[i].key_valid && !active[i].cacheable &&
                         !active[i].hit && !active[i].hit_flaky &&
                         active[i].n_closure == 5 &&
                         active[i].code == TESTCACHE_R_ACTIVE_PROOF_CONTRACT);
                TC_CHECK("activated identity differs from ordinary identity",
                         memcmp(active[i].key, ordinary.key, 32) != 0);
                for (size_t j = 0; j < i; j++)
                    TC_CHECK("different execution contracts never alias",
                             memcmp(active[i].key, active[j].key, 32) != 0);
                /* Deliberately inject a forbidden PASS through the low-level
                 * store: neither ordinary nor flaky records may skip proof. */
                testcache_store_pass_flaky(tc, active[i].key);
                testcache_probe_group_proof(tc, "test_demo_entry", modes[i],
                                           &again);
                TC_CHECK("poisoned active PASS cannot suppress fresh execution",
                         again.key_valid && !again.cacheable && !again.hit &&
                         !again.hit_flaky &&
                         memcmp(again.key, active[i].key, 32) == 0);
    return failures;
}

static int tc_policy_refusals(struct testcache *tc)
{
    int failures = 0;
    struct testcache_probe bad;
            testcache_probe_group_proof(tc, "test_demo_entry",
                                       (enum zcl_test_proof_contract)255, &bad);
            TC_CHECK("unknown execution policy refuses identity and reuse",
                     !bad.key_valid && !bad.cacheable && !bad.hit &&
                     bad.code == TESTCACHE_R_PROOF_CONTRACT_INVALID);
            testcache_probe_group_proof(tc, "test_explorer_index",
                                       ZCL_TEST_PROOF_STRESS, &bad);
            TC_CHECK("activation cannot qualify external-input closure",
                     !bad.key_valid && !bad.cacheable && !bad.hit &&
                     bad.code == TESTCACHE_R_EXTERNAL_INPUT);
            testcache_probe_group_proof(tc, "test_no_such_symbol_zzz",
                                       ZCL_TEST_PROOF_STRESS, &bad);
            TC_CHECK("activation cannot qualify unresolved closure",
                     !bad.key_valid && !bad.cacheable && !bad.hit &&
                     bad.code == TESTCACHE_R_ENTRY_UNRESOLVED);
    return failures;
}

static int tc_phase_policy_modes(void)
{
    int failures = 0;
    /* Activated execution has its own identity but must run even when a PASS
     * exists at that identity. Exercise the real closure and object store. */
    {
        struct testcache *tc = testcache_open(TC_FIX);
        TC_CHECK("policy fixture cache opens", tc != NULL);
        if (tc) {
            struct testcache_probe ordinary, none, active[4];
            testcache_probe_group(tc, "test_demo_entry", &ordinary);
            testcache_probe_group_proof(tc, "test_demo_entry",
                                       ZCL_TEST_PROOF_NONE, &none);
            TC_CHECK("NONE preserves ordinary key and stored hit",
                     ordinary.key_valid && none.key_valid && none.cacheable &&
                     none.hit && memcmp(ordinary.key, none.key, 32) == 0);
            const enum zcl_test_proof_contract modes[] = {
                ZCL_TEST_PROOF_STRESS, ZCL_TEST_PROOF_EVENT_LOG_KILL9,
                ZCL_TEST_PROOF_EVENT_LOG_BENCH, ZCL_TEST_PROOF_GOLDEN_TIMING,
            };
            const char *const names[] = {
                "ZCL_STRESS_TESTS", "ZCL_EVENT_LOG_KILL9_FUZZ",
                "ZCL_EVENT_LOG_BENCH_PROOF", "ZCL_GOLDEN_TIMING_STRICT",
            };
            for (size_t i = 0; i < 4; i++)
                failures += tc_policy_mode_case(tc, ordinary, modes, names,
                                                active, i);
            failures += tc_policy_refusals(tc);
            testcache_close(tc);
        }
    }
    return failures;
}

static int tc_phase_a2_verdict_store(uint8_t keyA[32], bool have_keyA)
{
    int failures = 0;
    /* ── Phase A2: receipt storage is independent from source inspection ── */
    TC_CHECK("separate verdict store starts empty",
             tc_shell("rm -rf %s", TC_STORE) &&
             mkdir(TC_STORE, 0755) == 0 &&
             setenv("ZCL_TESTCACHE_STORE_ROOT", TC_STORE, 1) == 0);
    {
        struct testcache *tc = testcache_open(TC_FIX);
        TC_CHECK("cache opens with a separate verdict store", tc != NULL);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("separate store does not borrow the source-local PASS",
                     p.cacheable && !p.hit && have_keyA &&
                     memcmp(keyA, p.key, 32) == 0);
            if (p.cacheable) testcache_store_pass(tc, p.key);
            testcache_close(tc);
        }
    }
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("separate verdict store persists its exact PASS",
                     p.cacheable && p.hit);
            testcache_close(tc);
        }
    }
    unsetenv("ZCL_TESTCACHE_STORE_ROOT");
    return failures;
}

static int tc_seed_ineligible(struct testcache *tc, const struct testcache_probe *probe,
                               const struct testcache_probe *readback)
{
    int failures = 0;
    struct testcache_probe candidate = *probe;
    struct testcache_seed_counts counts = {0};
    testcache_seed_probe(tc, NULL, false, &counts);
    testcache_seed_probe(tc, &candidate, true, &counts);
    testcache_seed_probe(tc, readback, false, &counts);
    candidate.key_valid = false;
    testcache_seed_probe(tc, &candidate, false, &counts);
    candidate.key_valid = true;
    candidate.cacheable = false;
    testcache_seed_probe(tc, &candidate, false, &counts);
    TC_CHECK("empty or ineligible seeds are 0/0/0",
             counts.stored == 0 && counts.attempted == 0 && counts.failed == 0);
    return failures;
}

/* Exercise duplicate keys, disjoint shards, skip/miss rules and refusal.
 * The second pass injects pool allocation failure and must use serial writes. */
static int tc_seed_batch(struct testcache *tc, const struct testcache_probe *source,
                         bool refuse_pool)
{
    int failures = 0;
    struct testcache_probe probes[8];
    for (size_t i = 0; i < 8; i++) {
        probes[i] = *source;
        probes[i].key[0] = (uint8_t)(source->key[0] + (refuse_pool ? 16 : 1) + i);
    }
    memcpy(probes[1].key, probes[0].key, sizeof(probes[0].key));
    probes[4].hit = true;
    probes[5].hit = true;
    probes[6].key_valid = false;
    probes[7].cacheable = false;
    char shard[256];
    snprintf(shard, sizeof(shard), ".zvcs/objects/%02x", probes[3].key[0]);
    if (!mk_write(TC_STORE, shard, "blocked")) return 1;
    struct testcache_seed_counts counts = {0};
    if (refuse_pool) zcl_alloc_fault_fail_next("workpool_items");
    testcache_seed_probes(tc, probes, 8, 4, &counts);
    bool fault_consumed = !refuse_pool || zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    TC_CHECK("batch accounts duplicates and a refused store",
             fault_consumed && counts.attempted == 4 && counts.stored == 3 && counts.failed == 1);
    for (size_t i = 0; i < 3; i += 2) {
        uint8_t *bytes = NULL;
        size_t len = 0;
        bool ok = vcs_object_load_raw(TC_STORE, probes[i].key, &bytes, &len) == 0 &&
                  len == 56 && memcmp(bytes + 16, probes[i].key, 32) == 0;
        free(bytes);
        TC_CHECK("batch seed reads back its full key", ok);
    }
    uint8_t *missing = NULL;
    size_t missing_len = 0;
    bool absent = vcs_object_load_raw(TC_STORE, probes[4].key, &missing, &missing_len) != 0;
    free(missing);
    TC_CHECK("skipped batch entry is absent", absent);
    return failures;
}

static int tc_seed_counts(void)
{
    int failures = 0;
    struct testcache *tc = NULL;
    struct testcache_probe probe;
    struct testcache_seed_counts counts = {0};
    char shard[256];
    TC_CHECK("seed fixture private store",
             tc_shell("rm -rf %s", TC_STORE) &&
             mkdir(TC_STORE, 0755) == 0 &&
             setenv("ZCL_TESTCACHE_STORE_ROOT", TC_STORE, 1) == 0);
    tc = testcache_open(TC_FIX);
    TC_CHECK("seed fixture opens", tc != NULL);
    if (!tc)
        goto cleanup;
    testcache_probe_group(tc, "test_demo_entry", &probe);
    TC_CHECK("seed fixture has a missing valid key",
             probe.cacheable && probe.key_valid && !probe.hit);
    if (!probe.cacheable || !probe.key_valid || probe.hit)
        goto cleanup;
    snprintf(shard, sizeof(shard), ".zvcs/objects/%02x", probe.key[0]);
    TC_CHECK("seed shard blocked by a regular file",
             mk_write(TC_STORE, shard, "blocked"));
    testcache_seed_probe(tc, &probe, false, &counts);
    printf("  seed blocked: stored=%zu attempted=%zu failed=%zu\n",
           counts.stored, counts.attempted, counts.failed);
    TC_CHECK("seed failed publication is 0/1/1",
             counts.stored == 0 && counts.attempted == 1 && counts.failed == 1);
    struct testcache_probe readback;
    testcache_probe_group(tc, "test_demo_entry", &readback);
    TC_CHECK("failed seed cannot hit", !readback.hit);
    snprintf(shard, sizeof(shard), "%s/.zvcs/objects/%02x",
             TC_STORE, probe.key[0]);
    TC_CHECK("remove only shard blocker", unlink(shard) == 0);
    counts = (struct testcache_seed_counts){0};
    testcache_seed_probe(tc, &probe, false, &counts);
    TC_CHECK("seed successful publication is 1/1/0",
             counts.stored == 1 && counts.attempted == 1 && counts.failed == 0);
    testcache_probe_group(tc, "test_demo_entry", &readback);
    TC_CHECK("successful seed reads back the same key",
             readback.hit && memcmp(readback.key, probe.key, 32) == 0);
    failures += tc_seed_ineligible(tc, &probe, &readback);
    failures += tc_seed_batch(tc, &probe, false);
    failures += tc_seed_batch(tc, &probe, true);
cleanup:
    testcache_close(tc);
    unsetenv("ZCL_TESTCACHE_STORE_ROOT");
    return failures;
}

static int tc_phase_a3_flaky_store(void)
{
    int failures = 0;
    /* ── Phase A3: load-flaky PASS — the rerun-alone policy's cache contract.
     * test_parallel.c's rerun_load_flaky_groups gives a FAIL/WEDGED group one
     * alone rerun before it counts; when that rerun passes, the group is a
     * real PASS but must never look like an ORDINARY one on a later cache
     * hit — a cached hit must still say "this flaked once". Exercised here
     * directly against testcache (the module under test), not by forking a
     * whole suite: a flaky store sets hit_flaky, an ordinary store leaves it
     * clear, and storing over a flaky key with an ordinary PASS clears the
     * flag (a later genuine uncontended pass is not stuck flaky forever). */
    TC_CHECK("flaky-phase store starts empty",
             tc_shell("rm -rf %s", TC_STORE) &&
             mkdir(TC_STORE, 0755) == 0 &&
             setenv("ZCL_TESTCACHE_STORE_ROOT", TC_STORE, 1) == 0);
    {
        struct testcache *tc = testcache_open(TC_FIX);
        TC_CHECK("cache opens for the flaky-store phase", tc != NULL);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("flaky-phase key is cacheable", p.cacheable);
            testcache_store_pass_flaky(tc, p.key);

            struct testcache_probe p2;
            testcache_probe_group(tc, "test_demo_entry", &p2);
            TC_CHECK("a flaky-stored PASS still HITS", p2.cacheable && p2.hit);
            TC_CHECK("a flaky-stored PASS reports hit_flaky on probe",
                     p2.hit_flaky);

            /* An ordinary store_pass at the SAME key (a later, genuinely
             * uncontended run) must clear the flag — the flake is not a
             * permanent property of the key, only of the run that minted it. */
            testcache_store_pass(tc, p.key);
            struct testcache_probe p3;
            testcache_probe_group(tc, "test_demo_entry", &p3);
            TC_CHECK("an ordinary store over a flaky key clears hit_flaky",
                     p3.cacheable && p3.hit && !p3.hit_flaky);
            testcache_close(tc);
        }
    }
    unsetenv("ZCL_TESTCACHE_STORE_ROOT");
    return failures;
}

static int tc_phase_b_c_leaf_edits(uint8_t keyA[32], bool have_keyA)
{
    int failures = 0;
    /* ── Phase B: SOUNDNESS — edit a CLOSURE-MEMBER body => key changes, miss ── */
    TC_CHECK("rewrite leaf body", write_fixture(TC_LEAF_B, TC_OTHER_A, TC_H_A));
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("still cacheable after leaf edit", p.cacheable);
            TC_CHECK("leaf-body edit changes the key",
                     p.cacheable && have_keyA && memcmp(keyA, p.key, 32) != 0);
            TC_CHECK("edited-closure key MISSES the old stored PASS",
                     p.cacheable && !p.hit);
            testcache_close(tc);
        }
    }

    /* ── Phase C: SELECTIVITY — restore leaf, edit an OUT-OF-closure file ──
     * key returns to keyA and the earlier stored PASS still hits (persisted). */
    TC_CHECK("restore leaf, edit unrelated tc_other",
             write_fixture(TC_LEAF_A, TC_OTHER_B, TC_H_A));
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("unrelated edit leaves the key unchanged",
                     p.cacheable && have_keyA && memcmp(keyA, p.key, 32) == 0);
            TC_CHECK("unchanged key still HITS across reopen (persisted PASS)",
                     p.cacheable && p.hit);
            testcache_close(tc);
        }
    }
    return failures;
}

static int tc_phase_c2_snapshot(uint8_t keyA[32], bool have_keyA)
{
    int failures = 0;
    /* ── Phase C2: resident snapshot mode never rebuilds or trusts an edit ──
     * The verified index still describes Phase C. An in-closure edit must run
     * fresh; an out-of-closure edit may reuse the exact stored PASS. */
    TC_CHECK("snapshot fixture edits reachable leaf without refreshing graph",
             mk_write(TC_FIX, "core/modules/net/src/tc_leaf.c", TC_LEAF_B));
    {
        const char *changed[] = {"core/modules/net/src/tc_leaf.c"};
        struct testcache *tc = testcache_open_snapshot(TC_FIX, changed, 1);
        TC_CHECK("snapshot cache opens existing verified index", tc != NULL);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("snapshot closure reaching edit is uncacheable",
                     !p.cacheable &&
                     p.code == TESTCACHE_R_CHANGED_INPUT);
            testcache_probe_group_proof(tc, "test_demo_entry",
                                       ZCL_TEST_PROOF_STRESS, &p);
            TC_CHECK("activated snapshot cannot identify an edited closure",
                     !p.key_valid && !p.cacheable && !p.hit &&
                     p.code == TESTCACHE_R_CHANGED_INPUT);
            testcache_close(tc);
        }
    }
    TC_CHECK("snapshot fixture restores closure and edits unrelated source",
             write_fixture(TC_LEAF_A, TC_OTHER_A, TC_H_A));
    {
        const char *changed[] = {"core/modules/net/src/tc_other.c"};
        struct testcache *tc = testcache_open_snapshot(TC_FIX, changed, 1);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("snapshot excludes unrelated edit and reuses exact PASS",
                     p.cacheable && p.hit && have_keyA &&
                     memcmp(keyA, p.key, 32) == 0);
            testcache_close(tc);
        }
    }
    return failures;
}

static int tc_phase_d_uncacheable(void)
{
    int failures = 0;
    /* ── Phase D: UNCACHEABLE cases ── */
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            struct testcache_probe pd;
            testcache_probe_group(tc, "test_explorer_index", &pd);
            TC_CHECK("external-input denylisted group is uncacheable",
                     !pd.cacheable);

            struct testcache_probe pu;
            testcache_probe_group(tc, "test_no_such_symbol_zzz", &pu);
            TC_CHECK("unresolved entry symbol is uncacheable", !pu.cacheable);
            testcache_close(tc);
        }
    }
    return failures;
}

static int tc_phase_e_header(uint8_t keyA[32], bool have_keyA)
{
    int failures = 0;
    /* ── Phase E: header edit (an included file) also changes the key ── */
    TC_CHECK("edit included header", write_fixture(TC_LEAF_A, TC_OTHER_A, TC_H_B));
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("included-header edit changes the key",
                     p.cacheable && have_keyA && memcmp(keyA, p.key, 32) != 0);
            testcache_close(tc);
        }
    }
    return failures;
}

static int tc_phase_f_def_registry(void)
{
    int failures = 0;
    /* ── Phase F: a *.def registry edit MOVES the key ──────────────────────
     * The include graph is built from the compiler's depfiles, and the depfile
     * lists tc_registry.def as a prerequisite of tc_top.c. Filtering
     * prerequisites by a .h/.hpp/.hh extension allowlist dropped every *.def
     * from the graph, so editing an X-macro registry — the command catalog, the
     * condition registry, the sync-kernel catalog — changed a group's behavior
     * and busted NO cache key, and was not flagged truncated either. */
    TC_CHECK("restore pristine fixture", write_fixture(TC_LEAF_A, TC_OTHER_A,
                                                       TC_H_A));
    uint8_t key_defA[32];
    bool have_defA = false;
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("registry .def is IN the closure (5 files)",
                     p.cacheable && p.n_closure == 5);
            if (p.cacheable) { memcpy(key_defA, p.key, 32); have_defA = true; }
            testcache_close(tc);
        }
    }
    TC_CHECK("edit the .def registry (add a row)",
             write_fixture_full(TC_TOP, TC_LEAF_A, TC_OTHER_A, TC_H_A,
                                TC_DEF_B));
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("a .def registry edit CHANGES the key",
                     p.cacheable && have_defA &&
                     memcmp(key_defA, p.key, 32) != 0);
            testcache_close(tc);
        }
    }
    return failures;
}

static int tc_phase_g_no_graph(void)
{
    int failures = 0;
    /* ── Phase G: an absent include graph is UNCACHEABLE, not header-free ──
     * With no depfiles under build/, codeindex produces zero include edges. That
     * is not a smaller-but-complete closure — it is NO closure, and it was never
     * reported truncated, so on a fresh clone or after `make clean` every key
     * silently covered zero headers and a stale PASS could be served. */
    TC_CHECK("restore pristine fixture", write_fixture(TC_LEAF_A, TC_OTHER_A,
                                                       TC_H_A));
    TC_CHECK("remove every depfile (simulate a fresh/cleaned tree)",
             tc_shell("rm -rf %s/build", TC_FIX));
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            TC_CHECK("depfile count is zero", testcache_depfile_count(tc) == 0);
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("absent include graph => UNCACHEABLE (not a header-free key)",
                     !p.cacheable);
            TC_CHECK("and it says so with a stable reason code",
                     p.code == TESTCACHE_R_NO_INCLUDE_GRAPH);
            failures += tc_missing_graph_activated(tc);
            testcache_close(tc);
        }
    }
    return failures;
}

static int tc_phase_h_stress_env(void)
{
    int failures = 0;
    /* ── Phase H: coverage-gating env is IN the key ────────────────────────
     * ~16 groups `return 0` from a `SKIP (set ZCL_STRESS_TESTS=1 ...)` path, so
     * their source bytes are identical whether the stress lane ran or not.
     * Without the environment in the key, a normal run stored a PASS for the
     * SKIPPING variant and a later ZCL_STRESS_TESTS=1 run got a HIT and never
     * executed the stress lane at all — a confirmed false green. */
    TC_CHECK("restore pristine fixture", write_fixture(TC_LEAF_A, TC_OTHER_A,
                                                       TC_H_A));
    /* The caller's ZCL_STRESS_TESTS is captured before anything moves it and
     * put back at the end of this phase. To keep that restore load-bearing no
     * matter what the ambient environment happens to be, the phase installs its
     * own sentinel as the value it must come back to — so the assertion below
     * fails if the restore degrades to an unconditional unsetenv, whether or
     * not the real caller had the variable set. */
    struct tc_envsave caller_stress, phase_stress;
    tc_env_capture(&caller_stress, "ZCL_STRESS_TESTS");
    setenv("ZCL_STRESS_TESTS", "tc-phase-h-sentinel", 1);
    tc_env_capture(&phase_stress, "ZCL_STRESS_TESTS");

    /* Drop every verdict the earlier phases stored. They ran under the
     * CALLER's ZCL_STRESS_TESTS, so when the suite itself is invoked with
     * ZCL_STRESS_TESTS=1 their keys are exactly the stress key this phase is
     * about to probe, and the "MISSES the non-stress PASS" assertion HITS one
     * of their records instead of missing. Restoring the pristine fixture
     * rewrites the sources but not the CAS, so the records outlive it. This
     * phase is the one place that needs an empty verdict store rather than an
     * empty source tree, and clearing it is what makes the assertion mean the
     * same thing under `make t-fast` and under ZCL_STRESS_TESTS=1. */
    TC_CHECK("clear verdicts stored by earlier phases",
             tc_shell("rm -rf %s/.zvcs/objects", TC_FIX));

    uint8_t key_nostress[32];
    bool have_nostress = false;
    unsetenv("ZCL_STRESS_TESTS");
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("cacheable with ZCL_STRESS_TESTS unset", p.cacheable);
            if (p.cacheable) {
                memcpy(key_nostress, p.key, 32);
                have_nostress = true;
                testcache_store_pass(tc, p.key);
            }
            testcache_close(tc);
        }
    }
    setenv("ZCL_STRESS_TESTS", "1", 1);
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            TC_CHECK("ZCL_STRESS_TESTS=1 changes the key",
                     p.cacheable && have_nostress &&
                     memcmp(key_nostress, p.key, 32) != 0);
            TC_CHECK("so the stress run MISSES the non-stress PASS and re-runs",
                     p.cacheable && !p.hit);
            testcache_close(tc);
        }
    }
    tc_env_restore(&phase_stress, "ZCL_STRESS_TESTS");
    {
        const char *back = getenv("ZCL_STRESS_TESTS");
        TC_CHECK("phase H puts the caller's ZCL_STRESS_TESTS back",
                 back && strcmp(back, "tc-phase-h-sentinel") == 0);
    }
    tc_env_restore(&caller_stress, "ZCL_STRESS_TESTS");
    return failures;
}

static bool tc_home_probe(const char *home, bool store, uint8_t key[32], bool *hit)
{
    if (setenv("HOME", home, 1) != 0) return false;
    struct testcache *tc = testcache_open(TC_FIX);
    if (!tc) return false;
    struct testcache_probe p = {0};
    testcache_probe_group(tc, "test_demo_entry", &p);
    bool ok = p.key_valid && p.cacheable;
    if (ok) {
        memcpy(key, p.key, 32);
        *hit = p.hit;
        if (store) testcache_store_pass(tc, p.key);
    }
    testcache_close(tc);
    return ok;
}

static int tc_phase_home_isolation(void)
{
    int failures = 0;
    struct tc_envsave saved;
    tc_env_capture(&saved, "HOME");
    TC_CHECK("HOME isolation restores its fixture",
             write_fixture(TC_LEAF_A, TC_OTHER_A, TC_H_A));
    TC_CHECK("HOME isolation starts with an empty verdict store",
             tc_shell("rm -rf %s/.zvcs/objects", TC_FIX));
    uint8_t first[32] = {0}, second[32] = {0};
    bool first_hit = false, second_hit = false;
    bool ok = tc_home_probe("/isolated/home-a", true, first, &first_hit) &&
        tc_home_probe("/isolated/home-b", false, second, &second_hit);
    TC_CHECK("HOME changes preserve the cache key and reuse the stored PASS",
             ok && !first_hit && second_hit && memcmp(first, second, 32) == 0);
    tc_env_restore(&saved, "HOME");
    return failures;
}

static int tc_phase_inherited_flags(void)
{
    int failures = 0;
    /* Inherited flags still affect ordinary execution. The activated-key
     * extension must not remove any flag from the existing parent digest. */
    const char *const proof_flags[] = {
        "ZCL_STRESS_TESTS", "ZCL_EVENT_LOG_KILL9_FUZZ",
        "ZCL_EVENT_LOG_BENCH_PROOF", "ZCL_GOLDEN_TIMING_STRICT",
    };
    for (size_t i = 0; i < 4; i++) {
        struct tc_envsave caller_flag;
        tc_env_capture(&caller_flag, proof_flags[i]);
        TC_CHECK("clear inherited proof flag", unsetenv(proof_flags[i]) == 0);
        uint8_t unset_key[32] = {0};
        bool unset_valid = false;
        struct testcache *tc = testcache_open(TC_FIX);
        TC_CHECK("inherited flag fixture opens", tc != NULL);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            unset_valid = p.key_valid;
            memcpy(unset_key, p.key, sizeof(unset_key));
            testcache_close(tc);
        }
        const char *const values[] = {"0", "1", "2"};
        uint8_t value_keys[3][32] = {{0}};
        for (size_t v = 0; v < 3; v++) {
            TC_CHECK("set inherited proof flag",
                     setenv(proof_flags[i], values[v], 1) == 0);
            tc = testcache_open(TC_FIX);
            TC_CHECK("inherited value fixture opens", tc != NULL);
            if (tc) {
                struct testcache_probe p;
                testcache_probe_group(tc, "test_demo_entry", &p);
                TC_CHECK("inherited flag differs from unset ordinary key",
                         unset_valid && p.key_valid && p.cacheable &&
                         memcmp(unset_key, p.key, 32) != 0);
                memcpy(value_keys[v], p.key, 32);
                for (size_t earlier = 0; earlier < v; earlier++)
                    TC_CHECK("inherited values remain distinct",
                             memcmp(value_keys[earlier], p.key, 32) != 0);
                testcache_close(tc);
            }
        }
        tc_env_restore(&caller_flag, proof_flags[i]);
    }
    return failures;
}

static int tc_phase_fast_record(void)
{
    int failures = 0;
    /* Fast-CI's frozen source record is orchestration identity, not test
     * behavior. Hashing it globally defeats the closure key: even a docs-only
     * rebase changes the record and invalidates every unrelated group. */
    struct tc_envsave caller_fast_record;
    uint8_t key_fast_a[32], key_fast_b[32];
    bool have_fast_a = false, have_fast_b = false;
    tc_env_capture(&caller_fast_record, "ZCL_FAST_BUILD_SOURCE_RECORD");
    setenv("ZCL_FAST_BUILD_SOURCE_RECORD", "source-a mutation-a", 1);
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            if (p.cacheable) {
                memcpy(key_fast_a, p.key, sizeof(key_fast_a));
                have_fast_a = true;
            }
            testcache_close(tc);
        }
    }
    setenv("ZCL_FAST_BUILD_SOURCE_RECORD", "source-b mutation-b", 1);
    {
        struct testcache *tc = testcache_open(TC_FIX);
        if (tc) {
            struct testcache_probe p;
            testcache_probe_group(tc, "test_demo_entry", &p);
            if (p.cacheable) {
                memcpy(key_fast_b, p.key, sizeof(key_fast_b));
                have_fast_b = true;
            }
            testcache_close(tc);
        }
    }
    TC_CHECK("fast-CI source-record control does not globally bust closure keys",
             have_fast_a && have_fast_b &&
             memcmp(key_fast_a, key_fast_b, sizeof(key_fast_a)) == 0);
    tc_env_restore(&caller_fast_record, "ZCL_FAST_BUILD_SOURCE_RECORD");
    /* The lint-only per-TU cache knob has no bearing on test verdicts. */
    failures += tc_non_test_controls_stable();
    return failures;
}

static int tc_phase_env_restore_probe(void)
{
    int failures = 0;
    /* Both branches of the capture/restore pair on a private variable, so the
     * "caller had it set" case above is not the only one covered. test.c runs
     * this group in-process ahead of 125 more groups; leaking either branch
     * silently moves those groups onto a different coverage path. */
    {
        const char *probe = "ZCL_TESTCACHE_ENV_RESTORE_PROBE";
        struct tc_envsave s;
        setenv(probe, "caller-value", 1);
        tc_env_capture(&s, probe);
        setenv(probe, "phase-value", 1);
        tc_env_restore(&s, probe);
        const char *v = getenv(probe);
        TC_CHECK("a SET caller value survives a phase that overwrites it",
                 v && strcmp(v, "caller-value") == 0);

        unsetenv(probe);
        tc_env_capture(&s, probe);
        setenv(probe, "phase-value", 1);
        tc_env_restore(&s, probe);
        TC_CHECK("an UNSET caller value is left unset, not invented",
                 getenv(probe) == NULL);
    }
    return failures;
}

static int tc_phase_i_denylist(void)
{
    int failures = 0;
    /* ── Phase I: the denylist matches EXACT names, and covers the binaries ──
     * The old strstr() form could not list "net" (it would have swallowed
     * netmask/subnet/net_bootstrap), which is exactly why test_net — a group
     * that execs built binaries and gates coverage on ZCL_STRESS_TESTS — went
     * uncovered. Exact matching makes it listable without collateral. */
    TC_CHECK("exact-name denylist covers test_net",
             testcache_group_is_denylisted("test_net"));
    TC_CHECK("and does NOT swallow the unrelated test_net_bootstrap",
             !testcache_group_is_denylisted("test_net_bootstrap"));
    TC_CHECK("bare (unprefixed) names match too",
             testcache_group_is_denylisted("net"));
    TC_CHECK("groups that exec built binaries or external artifacts are denylisted",
             testcache_group_is_denylisted("test_cli_argv_strict") &&
             testcache_group_is_denylisted("test_kill9_recovery") &&
             testcache_group_is_denylisted("test_wallet_view") &&
             tc_acme_and_agent_policy() &&
             testcache_group_is_denylisted("test_replay_canary_verdict"));
    TC_CHECK("a plain in-tree unit group stays cacheable",
             !testcache_group_is_denylisted("test_hkdf_sha256_rfc5869"));
    return failures;
}

static int tc_phase_j_toolkey(void)
{
    int failures = 0;
    /* ── Phase J: the toolkey binds the FLAGS, not just the compiler ───────
     * BUILD_COMPILER_ID fingerprints the CC/CXX argv and tool bytes only, so
     * the -O1 fast profile and the -O3 release profile shared one keyspace and
     * a PASS recorded by `make t-fast` was honored by the release gate binary.
     * The Makefile now injects a per-profile digest over the effective compile
     * flags; a 64-hex toolkey proves that define reached this TU rather than
     * the __VERSION__ fallback. */
    {
        const char *tk = testcache_toolkey();
        size_t n = tk ? strlen(tk) : 0;
        bool hex64 = (n == 64);
        for (size_t i = 0; i < n && hex64; i++)
            if (!((tk[i] >= '0' && tk[i] <= '9') ||
                  (tk[i] >= 'a' && tk[i] <= 'f')))
                hex64 = false;
        TC_CHECK("toolkey is a 64-hex flags-bound digest (not the fallback)",
                 hex64);
        char d[13];
        testcache_toolkey_digest12(d);
        TC_CHECK("toolkey digest12 is 12 chars", strlen(d) == 12);
    }
    return failures;
}

static int tc_phase_makefile_toolkey(void)
{
    int failures = 0;
    /* Each needle is text this change INTRODUCED. The bare variable names
     * (TEST_FAST_EPOCH_COMPILE_FLAGS et al) are not: the epoch machinery has
     * defined all three for a long time, so asserting on them pinned nothing —
     * revert the toolkey plumbing entirely and they still matched. What is new
     * is the derivation tag and the per-profile injection of it. */
    TC_CHECK("Makefile derives the toolkey per PROFILE + compile flags",
             file_contains("Makefile", "zcl.testcache.toolkey.v1") &&
             file_contains("Makefile",
                           "$(call TESTCACHE_TOOLKEY_CPPFLAGS,"
                           "$(TEST_FAST_PROFILE),"
                           "TEST_FAST_CACHE_FLAGS)") &&
             file_contains("Makefile",
                           "override TEST_FAST_CACHE_FLAGS = "
                           "$(TEST_FAST_EPOCH_COMPILE_FLAGS) "
                           "harness-src-opt=$(TEST_FAST_HARNESS_OPT);"
                           "except=test_parallel,testcache") &&
             file_contains("Makefile",
                           "$(call TESTCACHE_TOOLKEY_CPPFLAGS,"
                           "$(TEST_REL_PROFILE),"
                           "TEST_REL_EPOCH_COMPILE_FLAGS)") &&
             file_contains("Makefile",
                           "$(call TESTCACHE_TOOLKEY_CPPFLAGS,"
                           "$(TEST_ASAN_PROFILE),"
                           "TEST_ASAN_EPOCH_COMPILE_FLAGS)"));
    return failures;
}

static int tc_phase_k_headline(void)
{
    int failures = 0;
    /* ── Phase K: the headline cannot claim a cold pass for a cached run ───
     * test_parallel printed "ALL TESTS PASSED" whether it ran 743 groups or 1,
     * and the push gate greps that exact string. Source-contract assertions:
     * this module cannot fork a whole suite run, but it can pin the two
     * behaviors that make the headline honest. */
    TC_CHECK("runner emits a machine-greppable SUITE VERDICT line",
             file_contains("tests/harness/src/test_parallel.c",
                           "SUITE VERDICT mode=%s"));
    TC_CHECK("runner marks a cached pass as (CACHED)",
             file_contains("tests/harness/src/test_parallel.c",
                           "ALL TESTS PASSED (CACHED)"));
    TC_CHECK("runner never stores a self-skipped group as PASS",
             file_contains("tests/harness/src/test_parallel.c",
                           "results[i].skip_markers == 0"));
    return failures;
}

static int tc_phase_k_unobserved(void)
{
    int failures = 0;
    /* An environment-dependent leg that never reported is NOT a skip. The
     * group ran and hard-asserted every leg that does not depend on the
     * environment; only an observation was missing. Two things must both hold,
     * and they pull in opposite directions:
     *
     *   * It must stay OUT of the verdict cache. Caching it would let a loaded
     *     box mint a receipt that a later run reuses as if the leg had been
     *     proven — a skip laundered into a PASS.
     *   * It must NOT block the push. Grading a Tor bootstrap window FAIL
     *     measures the box's spare capacity, not the code, and would leave a
     *     busy or honestly slow machine permanently unable to push. This
     *     project keeps slow boxes precisely because they are the instrument
     *     that finds fast-hardware assumptions; a gate they can never pass
     *     destroys that signal.
     *
     * The sentinel spelling is the hinge between the two files: the runner
     * counts the literal "SKIP (" as unexecuted coverage, so if this site is
     * ever reworded back to SKIP the push gate silently starts refusing every
     * loaded run again. Pin it. */
    TC_CHECK("runner never stores an environment-unobserved group as PASS",
             file_contains("tests/harness/src/test_parallel.c",
                           "results[i].env_unobserved == 0"));
    TC_CHECK("runner reports env_unobserved in the machine verdict",
             file_contains("tests/harness/src/test_parallel.c",
                           "env_unobserved=%d load_flaky=%d toolkey=%s"));
    TC_CHECK("the onion bootstrap window prints UNOBSERVED, never SKIP",
             file_contains("tests/harness/src/test_onion_bootstrap.c",
                           "UNOBSERVED (tor bootstrap did not complete"));
    TC_CHECK("params-gated simnet legs report UNOBSERVED, never SKIP",
             file_contains(
                 "tests/harness/src/test_simnet_sapling_shielded_send.c",
                 "UNOBSERVED (params-gated shielded legs)") &&
             file_contains(
                 "tests/harness/src/test_simnet_shielded_wallet_e2e.c",
                 "UNOBSERVED (~/.zcash-params absent") &&
             file_contains("tests/harness/src/test_simnet_zmsg_onchain.c",
                           "UNOBSERVED (real-prover leg)") &&
             file_contains("tests/harness/src/test_shielded_payment_gate.c",
                           "UNOBSERVED (ZCL_STRESS_TESTS=1 but Sapling "
                           "params absent"));
    TC_CHECK("pre-push accepts an unobserved leg but still refuses a skip",
             file_contains("tools/agent_fast_ci.sh",
                           "rejected an environment-unobserved leg") &&
             file_contains("tools/agent_fast_ci.sh",
                           "accepted a runtime SKIP"));
    return failures;
}

static int tc_phase_k_receipts(void)
{
    int failures = 0;
    TC_CHECK("pre-push opts into exact per-group PASS receipts",
             file_contains("tools/agent_fast_ci.sh",
                           "T_FAST_EXACT_ARGS=--cache "
                           "--activate-proof-contracts") &&
             file_contains("Makefile",
                           "--exact=$(EXACT_ONLY_MATCHED) $(T_FAST_EXACT_ARGS)"));
    TC_CHECK("pre-push rejects skips and incomplete receipt accounting",
             file_contains("tools/agent_fast_ci.sh",
                           "focused receipt invalid reason=self_skips") &&
             file_contains("tools/agent_fast_ci.sh",
                           "focused receipt invalid reason=accounting"));
    TC_CHECK("v6 key binds exec artifacts, shared harness and retires older PASS records",
             file_contains("tests/harness/src/testcache.c",
                           "zcl.testcache.key.v6"));
    /* The label has to describe the run, not the flag. Keying it on cache_mode
     * made `ZCL_TEST_CACHE=1 ... --only=<group>` report "mode=cached ...
     * groups_cached=0" and the (CACHED) headline for a run in which everything
     * executed — a second misreport inside the change whose whole point is that
     * the headline must say what the run did. */
    TC_CHECK("the CACHED label is derived from what was served, not the flag",
             file_contains("tests/harness/src/test_parallel.c",
                           "bool served_from_cache = (cached_count > 0);") &&
             !file_contains("tests/harness/src/test_parallel.c",
                            "(cache_mode == CACHE_ON) ? \"cached\" : \"cold\""));
    TC_CHECK("gate rejects a cached run instead of reporting GATE OK",
             file_contains("tools/scripts/gate-and-report.sh",
                           "ALL TESTS PASSED (CACHED)") &&
             file_contains("tools/scripts/gate-and-report.sh",
                           "SUITE REJECTED"));
    /* The needle is the RECIPE, not the word. "--no-cache" already appeared in
     * a prose comment near the top of the Makefile long before this change, so
     * matching it passed with the retry fix fully reverted. Only the retry
     * invocation itself distinguishes the two. */
    TC_CHECK("CI retry runs cold so a flake cannot be laundered into a PASS",
             file_contains("Makefile",
                           "$(TEST_PARALLEL_REL_ACTIVE) --no-cache"));
    return failures;
}

static int tc_phase_l_rerun_policy(void)
{
    int failures = 0;
    /* ── Phase L: rerun-alone policy (test_parallel.c) — source-contract
     * pins. This module cannot fork a whole 8-worker suite run to reproduce
     * the actual race (that is exactly the flake the policy exists for), so
     * — same pattern as the SUITE VERDICT pins above — pin the shapes that
     * make the four scenarios true: flaky-then-pass, fail-then-fail,
     * watchdog-then-pass, and the cache-hit reprint. The behavioral half
     * (testcache_store_pass_flaky / hit_flaky round-trip) is exercised for
     * real above in Phase A3; this is the harness-side wiring around it. */
    TC_CHECK("a FAIL/WEDGED group gets exactly one alone rerun before it counts",
             file_contains("tests/harness/src/test_parallel.c",
                           "static void rerun_load_flaky_groups(") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "bool first_pass = !results[i].signaled && "
                           "results[i].exit_code == 0;") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "if (fu == 0) continue; /* an ordinary pass: "
                           "nothing to rerun */"));
    {
        static const char *const exclusion_pins[] = {
            "static bool group_excluded_from_rerun(",
            "group_requires_exclusive_run(name)",
            ("if (group_excluded_from_rerun(&results[i], "
             "g_groups[i].name)) continue;"),
        };
        TC_CHECK("groups that already ran exclusively are excluded from "
                 "rerun-alone",
                 file_contains_all("tests/harness/src/test_parallel.c",
                                   exclusion_pins,
                                   sizeof(exclusion_pins) /
                                       sizeof(exclusion_pins[0])));
    }
    TC_CHECK("a group SIGNALED for a reason the harness did not cause "
             "(SIGSEGV/SIGABRT/SIGBUS/SIGFPE, or a SIGKILL nobody in this "
             "process sent) stays a hard failure with no rerun — decided "
             "from the `wedged` flag the deadline kill itself sets, never "
             "inferred from the signal number alone",
             file_contains("tests/harness/src/test_parallel.c",
                           "(r->signaled && !r->wedged);"));
    TC_CHECK("flaky-then-pass: an alone PASS sets load_flaky and prints "
             "LOAD-FLAKY with first= and alone_log=",
             file_contains("tests/harness/src/test_parallel.c",
                           "results[i].load_flaky = 1;") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "results[i].flaky_first_wedged = first_wedged;") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "printf(\"LOAD-FLAKY %s first=%s alone=PASS "
                           "first_log=%s \""));
    return failures;
}

static int tc_phase_l_report_contracts(void)
{
    int failures = 0;
    {
        static const char *const deadline_report_pins[] = {
            "print_failed_group_prefix(const char *name,",
            ("\"  - %s: timed out after %ds under the shared "
             "pool; retried \""),
            ("printf(\"  - %s: %s\", name, r->signaled ? "
             "\"signaled\" : \"exit\");"),
        };
        TC_CHECK("the failed-groups report names a deadline kill distinctly "
                 "from an ordinary signal/exit failure",
                 file_contains_all("tests/harness/src/test_parallel.c",
                                   deadline_report_pins,
                                   sizeof(deadline_report_pins) /
                                       sizeof(deadline_report_pins[0])));
    }
    TC_CHECK("watchdog-then-pass: the printed line distinguishes a WEDGED "
             "first attempt from a plain FAIL",
             file_contains("tests/harness/src/test_parallel.c",
                           "g_groups[i].name, first_wedged ? \"WEDGED\" : "
                           "\"FAIL\","));
    TC_CHECK("a load-flaky PASS is stored with the flaky flag, never as an "
             "indistinguishable ordinary PASS",
             file_contains("tests/harness/src/test_parallel.c",
                           "if (results[i].load_flaky)") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "testcache_store_pass_flaky(tc, probes[i].key);"));
    TC_CHECK("cache-hit reprint: a stored flaky PASS reprints LOAD-FLAKY on "
             "every future cache hit instead of hiding the flake",
             file_contains("tests/harness/src/test_parallel.c",
                           "if (probes[i].hit_flaky) {") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "printf(\"LOAD-FLAKY %s first=CACHED alone=PASS \""));
    TC_CHECK("the suite verdict line carries load_flaky=<n>",
             file_contains("tests/harness/src/test_parallel.c",
                           "env_unobserved=%d load_flaky=%d toolkey=%s%s"));
    TC_CHECK("load_flaky is counted from results, not just this run's reruns "
             "(a cache hit sets it on the same field)",
             file_contains("tests/harness/src/test_parallel.c",
                           "if (results[i].load_flaky) load_flaky_groups++;"));
    return failures;
}

static int tc_phase_m_unobserved_rerun(void)
{
    int failures = 0;
    /* ── Phase M: a PASS that prints UNOBSERVED also gets rerun alone ──────
     * The onion bootstrap window (test_onion_bootstrap) is the motivating
     * case: it can print "UNOBSERVED (" under a saturated shared pool while
     * every one of its assertions already passed. Before this phase existed,
     * that group had no second chance the way a FAIL/WEDGED group does, so
     * env_unobserved counted it against the suite verdict even though a
     * clean, uncontended rerun would have observed it fine. Same source-
     * contract-pin style as Phase L above: this module cannot fork a whole
     * pool run to reproduce the race, so it pins the shapes that make the
     * PASS-with-UNOBSERVED -> alone-and-OBSERVED path, and its never-cached
     * guarantee, true. */
    TC_CHECK("a PASS that printed UNOBSERVED also gets exactly one alone "
             "rerun, not just FAIL/WEDGED groups",
             file_contains("tests/harness/src/test_parallel.c",
                           "int fu = results[i].out_path[0]\n"
                           "                ? count_marker_lines(results[i]"
                           ".out_path, \"UNOBSERVED (\") : 0;") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "first_unobserved = true;"));
    TC_CHECK("the [rerun-alone] announcement names UNOBSERVED as its own "
             "reason, distinct from FAILED/WEDGED",
             file_contains("tests/harness/src/test_parallel.c",
                           "first_unobserved ? \"printed UNOBSERVED\""));
    TC_CHECK("UNOBSERVED-then-OBSERVED prints LOAD-UNOBSERVED with first= "
             "and alone= and marks the result load_unobserved",
             file_contains("tests/harness/src/test_parallel.c",
                           "results[i].load_unobserved = 1;") &&
             file_contains("tests/harness/src/test_parallel.c",
                           "printf(\"LOAD-UNOBSERVED %s first=UNOBSERVED "
                           "alone=OBSERVED \""));
    TC_CHECK("a load-unobserved PASS is never handed to the verdict store, "
             "unlike an ordinary load-flaky PASS",
             file_contains("tests/harness/src/test_parallel.c",
                           "!results[i].load_unobserved && probes &&"));
    return failures;
}

static int tc_phase_pb_cli_flags(void)
{
    int failures = 0;
    /* ── Phase PB: batched proof-reuse lookup over the routed set ── */
    {
        /* The runner's capsule-flag parser must size every prefix from
         * the literal itself: a hand-counted length once silently
         * rejected --capsule-graph-root (21 counted as 22) and dropped
         * its value's first byte. If any flag goes back to a magic
         * number, its sizeof needle below vanishes and this trips. */
        static const char *const cli_len_pins[] = {
            "sizeof(\"--write-capsule=\") - 1",
            "sizeof(\"--use-capsule=\") - 1",
            "sizeof(\"--capsule-source-id=\") - 1",
            "sizeof(\"--capsule-mutation-id=\") - 1",
            "sizeof(\"--capsule-source-cas=\") - 1",
            "sizeof(\"--capsule-graph-root=\") - 1",
        };
        TC_CHECK("capsule flag prefixes are compiler-sized, never "
                 "hand-counted",
                 file_contains_all("tests/harness/src/test_parallel.c",
                                   cli_len_pins,
                                   sizeof(cli_len_pins) /
                                       sizeof(cli_len_pins[0])));
    }
    return failures;
}

int test_testcache(void)
{
    int failures = 0;
    struct tc_envsave caller_store;
    tc_env_capture(&caller_store, "ZCL_TESTCACHE_STORE_ROOT");
    unsetenv("ZCL_TESTCACHE_STORE_ROOT");
    (void)tc_shell("rm -rf %s %s %s %s %s", TC_FIX, TC_STORE,
                   TC_FIX2, TC_CAP, TC_CAP2);

    /* ── Phase A: cacheable, miss, store, hit ── */
    uint8_t keyA[32];
    bool have_keyA = false;
    failures += tc_phase_a_store_hit(keyA, &have_keyA);
    failures += tc_observation_store_key_invariance();
    failures += tc_phase_policy_modes();
    failures += tc_phase_a2_verdict_store(keyA, have_keyA);
    failures += tc_phase_a3_flaky_store();
    failures += tc_seed_counts();
    failures += tc_phase_b_c_leaf_edits(keyA, have_keyA);
    failures += tc_phase_c2_snapshot(keyA, have_keyA);
    failures += tc_phase_d_uncacheable();
    failures += tc_phase_e_header(keyA, have_keyA);
    failures += tc_phase_f_def_registry();
    failures += tc_phase_g_no_graph();
    failures += tc_phase_h_stress_env();
    failures += tc_phase_home_isolation();
    failures += tc_phase_inherited_flags();
    failures += tc_phase_fast_record();
    failures += tc_phase_env_restore_probe();
    failures += tc_phase_i_denylist();
    failures += tc_phase_j_toolkey();
    failures += tc_phase_makefile_toolkey();
    failures += tc_phase_k_headline();
    failures += tc_phase_k_unobserved();
    failures += tc_phase_k_receipts();
    failures += tc_phase_l_rerun_policy();
    failures += testcache_retry_result_contracts();
    failures += tc_phase_l_report_contracts();
    failures += tc_phase_m_unobserved_rerun();
    failures += tc_phase_pb_cli_flags();
    failures += tc_capsule_roundtrip();
    failures += tc_capsule_tamper();
    failures += tc_capsule_bindings();
    failures += tc_capsule_apply();
    failures += tc_capsule_reverify();
    failures += tc_capsule_live_revalidate();
    failures += tc_batch_parity();
    failures += tc_batch_stats();
    failures += tc_batch_invalidation();
    failures += tc_batch_failclosed();
    failures += tc_batch_special();
    failures += tc_batch_vanished();
    failures += tc_batch_restart_crosstree();
    failures += tc_batch_perf();
    failures += tc_one_shot_freshness();
    failures += tc_observation_roundtrip();
    failures += tc_action_inputs_phase();
    failures += tc_load_flaky_excerpt();
    failures += tc_excerpt_context_case();
    failures += tc_excerpt_evidence_case();
    failures += tc_exec_rail_real_tree();
    failures += tc_exec_rail_fixture();
    failures += tc_exec_binding_fixture();

    (void)tc_shell("rm -rf %s %s %s %s %s", TC_FIX, TC_STORE,
                   TC_FIX2, TC_CAP, TC_CAP2);
    tc_env_restore(&caller_store, "ZCL_TESTCACHE_STORE_ROOT");
    printf("test_testcache: %d failure(s)\n", failures);
    return failures;
}
