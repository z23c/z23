/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: The fleet fact table answers every seeded row, and answers an ask
 *          it has no row for without guessing.
 *
 * Two surfaces, one group: cognition/modules/fleetfacts (the table and the
 * query) and dev.know (the leaf), called in process through the real registry
 * so an input key the .def never declared fails here rather than from a shell.
 *
 * NOT proven here, and deliberately: that the lint gate rejects a bad row.
 * tools/lint/lintc/gate_fleet_facts.c carries its own `--selftest` over a fixture
 * table — an undeclared object, an undeclared relation, an UNKNOWN
 * confidence, a duplicated row, an empty why and an unused term each have to
 * fail before the gate will report on the real table — and `make
 * check-fleet-facts` runs that selftest before the scan on every lint cycle.
 * Reimplementing it here would be a second oracle over the same fixture. */
#include "test/test_core.h"

#include "command/native_command.h"
#include "config/command_catalog.h"
#include "fleetfacts/fleet_facts.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "sha3/sha3.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <string.h>

#define FFT_PATH "dev.fleet.know"

static bool fft_root_matches(const struct zcl_fleet_fact_v1 *row)
{
    static const char domain[] = "zcl.fleet_fact.v1";
    const char *const fields[] = {
        row->subject, row->relation, row->object, row->context
    };
    struct sha3_256_ctx hash;
    uint8_t digest[32];
    char expected[65];
    sha3_256_init(&hash);
    sha3_256_write(&hash, (const uint8_t *)domain, sizeof(domain));
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        sha3_256_write(&hash, (const uint8_t *)fields[i], strlen(fields[i]) + 1);
    sha3_256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), expected);
    return strcmp(row->provenance, expected) == 0;
}

/* ── one in-process invocation of the leaf ─────────────────────────────── */

struct fft_call {
    const char *setup_error;
    unsigned invocations;
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void fft_begin(struct fft_call *c)
{
    c->setup_error = NULL;
    c->invocations = 0;
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    c->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), FFT_PATH, NULL);
    zcl_command_reply_init(&c->reply, "zcl.dev_know.v1");
}

static void fft_end(struct fft_call *c);

static void fft_input_str(struct fft_call *c, const char *key, const char *value)
{
    if (c->setup_error) return;
    bool ok = json_push_kv_str(&c->input, key, value);
    const struct json_value *v = json_get(&c->input, key);
    if (!ok || !v || v->type != JSON_STR ||
        strcmp(json_get_str(v), value) != 0)
        c->setup_error = key;
}

static void fft_input_int(struct fft_call *c, const char *key, int64_t value)
{
    if (c->setup_error) return;
    bool ok = json_push_kv_int(&c->input, key, value);
    const struct json_value *v = json_get(&c->input, key);
    if (!ok || !v || v->type != JSON_INT || json_get_int(v) != value)
        c->setup_error = key;
}

static bool fft_run(struct fft_call *c)
{
    char why[192];

    if (c->setup_error) {
        printf("[input setup failed: %s] ", c->setup_error);
        fft_end(c);
        return false;
    }

    if (c->request.spec &&
        !zcl_command_registry_input_validate(c->request.spec, &c->input, why,
                                             sizeof(why))) {
        printf("[input rejected: %s] ", why);
        return false;
    }
    c->invocations++;
    zcl_native_handle_dev_know(&c->request, &c->reply);
    return true;
}

static void fft_end(struct fft_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static const struct json_value *fft_get(const struct fft_call *c,
                                        const char *key)
{
    return json_get(&c->reply.data, key);
}

static bool fft_bool(const struct fft_call *c, const char *key)
{
    const struct json_value *v = fft_get(c, key);
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static int64_t fft_int(const struct fft_call *c, const char *key)
{
    const struct json_value *v = fft_get(c, key);
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}

static const char *fft_row_str(const struct fft_call *c, size_t index,
                               const char *key)
{
    const struct json_value *rows = fft_get(c, "rows");
    const struct json_value *row = rows ? json_at(rows, index) : NULL;
    const struct json_value *v = row ? json_get(row, key) : NULL;
    return v && v->type == JSON_STR && json_get_str(v) ? json_get_str(v) : "";
}

/* ── the table ─────────────────────────────────────────────────────────── */

static int test_fleet_facts_table(void)
{
    int failures = 0;

    TEST("fleet_facts: every seeded row resolves through its own subject") {
        size_t count = zcl_fleet_facts_row_count();
        ASSERT(count >= 20);
        for (size_t i = 0; i < count; i++) {
            struct zcl_fleet_fact_v1 row;
            struct zcl_fleet_facts_answer_v1 answer;
            bool found = false;

            ASSERT(zcl_fleet_facts_get(i, &row));
            /* Every stored row is asserted, never unknown, and carries a
             * root and a reason: a row that cannot say why it is here is
             * indistinguishable from a guess. */
            ASSERT(row.confidence == ZCL_FLEET_CONFIDENCE_DOCTRINE ||
                   row.confidence == ZCL_FLEET_CONFIDENCE_OBSERVED);
            ASSERT(strlen(row.provenance) == 64);
            ASSERT(row.why[0] != '\0');
            ASSERT(row.subject[0] != '\0' && row.object[0] != '\0');

            ASSERT(zcl_fleet_facts_query(row.subject, row.relation,
                                         row.context,
                                         ZCL_FLEET_FACTS_MAX_ROWS, &answer));
            ASSERT(!answer.unknown);
            for (size_t j = 0; j < answer.row_count; j++)
                if (strcmp(answer.rows[j].provenance, row.provenance) == 0)
                    found = true;
            ASSERT(found);
        }
        PASS();
    }

    TEST("fleet_facts: the row root is the row, not the position") {
        struct zcl_fleet_fact_v1 a, b;
        ASSERT(zcl_fleet_facts_get(0, &a));
        ASSERT(zcl_fleet_facts_get(1, &b));
        ASSERT(strcmp(a.provenance, b.provenance) != 0);
        ASSERT(fft_root_matches(&a));
        ASSERT(fft_root_matches(&b));
        PASS();
    }

    TEST("fleet_facts: an unknown subject answers one UNKNOWN row, never none") {
        struct zcl_fleet_facts_answer_v1 answer;
        ASSERT(zcl_fleet_facts_query("no-such-subject", NULL, NULL, 8,
                                     &answer));
        ASSERT(answer.unknown);
        ASSERT_EQ(answer.row_count, (size_t)1);
        ASSERT_EQ(answer.total, (size_t)1);
        ASSERT(!answer.truncated);
        ASSERT(answer.rows[0].confidence == ZCL_FLEET_CONFIDENCE_UNKNOWN);
        ASSERT_STR_EQ(answer.rows[0].subject, "no-such-subject");
        ASSERT_STR_EQ(answer.rows[0].relation, "");
        ASSERT_STR_EQ(answer.rows[0].context, "");
        ASSERT_STR_EQ(answer.rows[0].object, "");
        ASSERT_STR_EQ(answer.rows[0].provenance,
                      "00000000000000000000000000000000"
                      "00000000000000000000000000000000");
        ASSERT(strstr(answer.rows[0].why, "doctrine nor observations") != NULL);
        ASSERT(strstr(answer.rows[0].why,
                      "Check relation and context against the exposed vocabularies") != NULL);
        ASSERT(strstr(answer.rows[0].why,
                      "retry with optional filters cleared") != NULL);
        PASS();
    }

    TEST("fleet_facts: an unknown filtered ask retains inputs and recovery guidance") {
        struct zcl_fleet_facts_answer_v1 answer;
        ASSERT(zcl_fleet_facts_query("no-such-subject", "trap_signature",
                                     "doctrine", 8, &answer));
        ASSERT(answer.unknown);
        ASSERT_EQ(answer.row_count, (size_t)1);
        ASSERT_EQ(answer.total, (size_t)1);
        ASSERT(!answer.truncated);
        ASSERT(answer.rows[0].confidence == ZCL_FLEET_CONFIDENCE_UNKNOWN);
        ASSERT_STR_EQ(answer.rows[0].subject, "no-such-subject");
        ASSERT_STR_EQ(answer.rows[0].relation, "trap_signature");
        ASSERT_STR_EQ(answer.rows[0].context, "doctrine");
        ASSERT_STR_EQ(answer.rows[0].object, "");
        ASSERT_STR_EQ(answer.rows[0].provenance,
                      "00000000000000000000000000000000"
                      "00000000000000000000000000000000");
        ASSERT(strstr(answer.rows[0].why, "doctrine nor observations") != NULL);
        ASSERT(strstr(answer.rows[0].why,
                      "Check relation and context against the exposed vocabularies") != NULL);
        ASSERT(strstr(answer.rows[0].why,
                      "retry with optional filters cleared") != NULL);
        PASS();
    }

    TEST("fleet_facts: a matching ask retains its doctrine reason") {
        struct zcl_fleet_facts_answer_v1 answer;
        ASSERT(zcl_fleet_facts_query("test_boot_phase", "trap_signature",
                                     "lane_state:proof", 16, &answer));
        ASSERT(!answer.unknown);
        ASSERT_EQ(answer.row_count, (size_t)1);
        ASSERT_EQ(answer.total, (size_t)1);
        ASSERT(!answer.truncated);
        ASSERT(answer.rows[0].confidence == ZCL_FLEET_CONFIDENCE_DOCTRINE);
        ASSERT_STR_EQ(answer.rows[0].subject, "test_boot_phase");
        ASSERT_STR_EQ(answer.rows[0].relation, "trap_signature");
        ASSERT_STR_EQ(answer.rows[0].context, "lane_state:proof");
        ASSERT_STR_EQ(answer.rows[0].object, "ram-generation-root");
        ASSERT_STR_EQ(answer.rows[0].why,
                      "its block-I/O probe burns under the suite tmpdir inside the "
                      "generation, and fsync on tmpfs never moves ru_oublock; "
                      "not load, not a flake");
        PASS();
    }

    TEST("fleet_facts: a malformed ask is refused, not answered") {
        struct zcl_fleet_facts_answer_v1 answer;
        ASSERT(!zcl_fleet_facts_query(NULL, NULL, NULL, 8, &answer));
        ASSERT(!zcl_fleet_facts_query("", NULL, NULL, 8, &answer));
        ASSERT(!zcl_fleet_facts_query("sonnet", NULL, NULL, 8, NULL));
        PASS();
    }

    TEST("fleet_facts: the relation filter narrows, and narrows exactly") {
        struct zcl_fleet_facts_answer_v1 all, requires;
        ASSERT(zcl_fleet_facts_query("train", NULL, NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &all));
        ASSERT(!all.unknown);
        ASSERT(all.total >= 2);
        ASSERT(zcl_fleet_facts_query("train", "requires", NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &requires));
        ASSERT(!requires.unknown);
        ASSERT(requires.total <= all.total);
        static const char *const objects[] = {
            "lint-fast-green", "rebase-onto-origin-main-tip",
        };
        ASSERT_EQ(requires.total, (size_t)2);
        ASSERT_EQ(requires.row_count, (size_t)2);
        ASSERT(!requires.truncated);
        for (size_t i = 0; i < requires.row_count; i++) {
            ASSERT_STR_EQ(requires.rows[i].relation, "requires");
            ASSERT_STR_EQ(requires.rows[i].object, objects[i]);
        }
        /* A relation the subject has no row for is UNKNOWN, not empty. */
        struct zcl_fleet_facts_answer_v1 none;
        ASSERT(zcl_fleet_facts_query("train", "lives_at", NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &none));
        ASSERT(none.unknown);
        ASSERT_EQ(none.row_count, (size_t)1);
        PASS();
    }

    TEST("fleet_facts: no DOCTRINE row names a model") {
        static const char *const models[] = {
            "opus", "sonnet", "haiku", "grok", "glm-5.3", "glm-5.3-flash",
        };
        for (size_t i = 0; i < sizeof models / sizeof models[0]; i++) {
            struct zcl_fleet_facts_answer_v1 a;
            ASSERT(zcl_fleet_facts_query(models[i], NULL, NULL,
                                         ZCL_FLEET_FACTS_MAX_ROWS, &a));
            /* Unknown, or dated ledger rows only: never doctrine. */
            for (size_t j = 0; j < a.row_count; j++)
                ASSERT(a.rows[j].confidence != ZCL_FLEET_CONFIDENCE_DOCTRINE);
        }
        /* A model the ledger never observed is one honest UNKNOWN row. */
        struct zcl_fleet_facts_answer_v1 sonnet;
        ASSERT(zcl_fleet_facts_query("sonnet", NULL, NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &sonnet));
        ASSERT(sonnet.unknown);
        ASSERT_EQ(sonnet.row_count, (size_t)1);
        ASSERT_STR_EQ(sonnet.rows[0].subject, "sonnet");
        /* A harness trap keeps its lesson without a model's name. */
        struct zcl_fleet_facts_answer_v1 lane, landing;
        bool saw_prompt = false, saw_exit = false;
        ASSERT(zcl_fleet_facts_query("lane", "trap_signature", NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &lane));
        ASSERT(zcl_fleet_facts_query("landing-failure", "trap_signature", NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &landing));
        for (size_t i = 0; i < lane.row_count; i++)
            saw_prompt = saw_prompt || strcmp(lane.rows[i].object,
                                              "permission-prompt-hang") == 0;
        for (size_t i = 0; i < landing.row_count; i++)
            saw_exit = saw_exit || strcmp(landing.rows[i].object,
                                          "uncommitted-exit") == 0;
        ASSERT(saw_prompt);
        ASSERT(saw_exit);
        PASS();
    }

_test_next:;
    return failures;
}

static int fft_expect_fact(const char *subject, const char *relation,
                           const char *object)
{
    int failures = 0;
    struct zcl_fleet_facts_answer_v1 answer;
    bool found = false;

    ASSERT(zcl_fleet_facts_query(subject, relation, NULL,
                                 ZCL_FLEET_FACTS_MAX_ROWS, &answer));
    for (size_t i = 0; i < answer.row_count; i++) {
        if (strcmp(answer.rows[i].relation, relation) == 0 &&
            strcmp(answer.rows[i].object, object) == 0)
            found = true;
    }
    if (!found)
        printf("[missing %s %s %s] ", subject, relation, object);
    ASSERT(found);
_test_next:;
    return failures;
}

static int test_fleet_facts_traps(void)
{
    int failures = 0;

    TEST("fleet_facts: proof-lock trap_signature is stray-lane-watcher and landing-worktree trap_signature is stale-installed-hook") {
        struct zcl_fleet_facts_answer_v1 lock, hook;
        bool saw_watcher = false;
        bool saw_hook = false;

        ASSERT(zcl_fleet_facts_query("proof-lock", "trap_signature", NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &lock));
        ASSERT(!lock.unknown);
        for (size_t i = 0; i < lock.row_count; i++) {
            ASSERT(lock.rows[i].confidence == ZCL_FLEET_CONFIDENCE_DOCTRINE);
            if (strcmp(lock.rows[i].object, "stray-lane-watcher") == 0)
                saw_watcher = true;
        }
        ASSERT(saw_watcher);

        ASSERT(zcl_fleet_facts_query("landing-worktree", "trap_signature", NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &hook));
        ASSERT(!hook.unknown);
        for (size_t i = 0; i < hook.row_count; i++) {
            if (strcmp(hook.rows[i].object, "stale-installed-hook") == 0)
                saw_hook = true;
        }
        ASSERT(saw_hook);
        PASS();
    }

    TEST("fleet_facts: measured train and proof traps resolve") {
        int missing = fft_expect_fact("train", "trap_signature",
                                      "stale-base-pinned-test");
        missing += fft_expect_fact("proof", "trap_signature",
                                   "dev-only-symbol-unguarded");
        missing += fft_expect_fact("proof", "requires",
                                   "impact-rule-per-source");
        ASSERT_EQ(missing, 0);
        PASS();
    }

    TEST("fleet_facts: source-identity trap_signature is ctime-bump and make-prerequisite trap_signature is later-defined-variable") {
        struct zcl_fleet_facts_answer_v1 ident, makeprereq;
        bool saw_ctime = false;
        bool saw_later = false;

        ASSERT(zcl_fleet_facts_query("source-identity", "trap_signature", NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &ident));
        ASSERT(!ident.unknown);
        for (size_t i = 0; i < ident.row_count; i++) {
            ASSERT(ident.rows[i].confidence == ZCL_FLEET_CONFIDENCE_DOCTRINE);
            if (strcmp(ident.rows[i].object, "ctime-bump") == 0)
                saw_ctime = true;
        }
        ASSERT(saw_ctime);

        ASSERT(zcl_fleet_facts_query("make-prerequisite", "trap_signature", NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &makeprereq));
        ASSERT(!makeprereq.unknown);
        for (size_t i = 0; i < makeprereq.row_count; i++) {
            if (strcmp(makeprereq.rows[i].object, "later-defined-variable") == 0)
                saw_later = true;
        }
        ASSERT(saw_later);
        PASS();
    }

    TEST("fleet_facts: full-lint trap_signature is standalone-tools-cold-build and test_hotswap_rollback trap_signature is stale-seal-fixture") {
        struct zcl_fleet_facts_answer_v1 full_lint, hotswap;
        bool saw_standalone = false;
        bool saw_stale_seal = false;

        ASSERT(zcl_fleet_facts_query("full-lint", "trap_signature", NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &full_lint));
        ASSERT(!full_lint.unknown);
        for (size_t i = 0; i < full_lint.row_count; i++) {
            ASSERT(full_lint.rows[i].confidence == ZCL_FLEET_CONFIDENCE_DOCTRINE);
            if (strcmp(full_lint.rows[i].object, "standalone-tools-cold-build") == 0)
                saw_standalone = true;
        }
        ASSERT(saw_standalone);

        ASSERT(zcl_fleet_facts_query("test_hotswap_rollback", "trap_signature", NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &hotswap));
        ASSERT(!hotswap.unknown);
        for (size_t i = 0; i < hotswap.row_count; i++) {
            if (strcmp(hotswap.rows[i].object, "stale-seal-fixture") == 0)
                saw_stale_seal = true;
        }
        ASSERT(saw_stale_seal);
        PASS();
    }

    TEST("fleet_facts: the context filter selects one microtheory") {
        struct zcl_fleet_facts_answer_v1 proof, doctrine;
        ASSERT(zcl_fleet_facts_query("test_boot_phase", NULL, "lane_state:proof",
                                     ZCL_FLEET_FACTS_MAX_ROWS, &proof));
        ASSERT(!proof.unknown);
        for (size_t i = 0; i < proof.row_count; i++)
            ASSERT_STR_EQ(proof.rows[i].context, "lane_state:proof");
        ASSERT(zcl_fleet_facts_query("test_boot_phase", NULL, "doctrine",
                                     ZCL_FLEET_FACTS_MAX_ROWS, &doctrine));
        ASSERT(doctrine.unknown);
        PASS();
    }

    TEST("fleet_facts: a row budget truncates loudly, never silently") {
        struct zcl_fleet_facts_answer_v1 full, cut;
        ASSERT(zcl_fleet_facts_query("lane", NULL, NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &full));
        ASSERT(full.total >= 2);
        ASSERT(!full.truncated);
        ASSERT(zcl_fleet_facts_query("lane", NULL, NULL, 1, &cut));
        ASSERT_EQ(cut.row_count, (size_t)1);
        ASSERT_EQ(cut.total, full.total);
        ASSERT(cut.truncated);
        PASS();
    }

    TEST("fleet_facts: the vocabularies are closed and non-empty") {
        ASSERT(zcl_fleet_facts_relation_count() >= 4);
        ASSERT(zcl_fleet_facts_context_count() >= 4);
        ASSERT(zcl_fleet_facts_term_count() >= 20);
        ASSERT(zcl_fleet_facts_relation_at(0) != NULL);
        ASSERT(zcl_fleet_facts_relation_at(
                   zcl_fleet_facts_relation_count()) == NULL);
        ASSERT(zcl_fleet_facts_context_at(
                   zcl_fleet_facts_context_count()) == NULL);
        ASSERT(zcl_fleet_facts_term_at(zcl_fleet_facts_term_count()) == NULL);
        ASSERT_STR_EQ(zcl_fleet_facts_confidence_name(
                          ZCL_FLEET_CONFIDENCE_DOCTRINE), "doctrine");
        ASSERT_STR_EQ(zcl_fleet_facts_confidence_name(
                          ZCL_FLEET_CONFIDENCE_UNKNOWN), "unknown");
        PASS();
    }

_test_next:;
    return failures;
}

/* ── the leaf ──────────────────────────────────────────────────────────── */

static int test_fleet_facts_leaf(void)
{
    int failures = 0;

    TEST("dev.know: registered read-only, dev-only, operator authority") {
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(), FFT_PATH, NULL);
        ASSERT(spec != NULL);
        /* `z23 dev know` is the ask an agent is told to make, and it reaches
         * this leaf through the declared alias, not a second registration. */
        ASSERT(spec->aliases && strcmp(spec->aliases, "dev.know") == 0);
        ASSERT(spec->handler == zcl_native_handle_dev_know);
        ASSERT_EQ((int)spec->effect, (int)ZCL_COMMAND_EFFECT_READ);
        ASSERT_EQ((int)spec->authority, (int)ZCL_COMMAND_AUTH_OPERATOR);
        ASSERT((spec->traits & ZCL_COMMAND_TRAIT_DEV_ONLY) != 0);
        PASS();
    }

    TEST("dev.know: --subject lane answers what a lane requires and refuses") {
        struct fft_call c;
        bool saw_requires = false;

        fft_begin(&c);
        fft_input_str(&c, "subject", "lane");
        ASSERT(fft_run(&c));
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        ASSERT(!fft_bool(&c, "unknown"));
        ASSERT(fft_int(&c, "row_count") >= 2);
        for (int64_t i = 0; i < fft_int(&c, "row_count"); i++) {
            ASSERT_STR_EQ(fft_row_str(&c, (size_t)i, "subject"), "lane");
            ASSERT_STR_EQ(fft_row_str(&c, (size_t)i, "confidence"), "doctrine");
            ASSERT(strlen(fft_row_str(&c, (size_t)i, "provenance")) == 64);
            ASSERT(fft_row_str(&c, (size_t)i, "why")[0] != '\0');
            if (strcmp(fft_row_str(&c, (size_t)i, "relation"),
                       "requires") == 0)
                saw_requires = true;
        }
        ASSERT(saw_requires);
        fft_end(&c);
        PASS();
    }

    TEST("dev.know: a trap signature names its trap") {
        struct fft_call c;

        fft_begin(&c);
        fft_input_str(&c, "subject", "test_boot_phase");
        fft_input_str(&c, "relation", "trap_signature");
        ASSERT(fft_run(&c));
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        ASSERT(!fft_bool(&c, "unknown"));
        ASSERT_EQ(fft_int(&c, "row_count"), (int64_t)1);
        ASSERT_STR_EQ(fft_row_str(&c, 0, "object"), "ram-generation-root");
        fft_end(&c);
        PASS();
    }

    TEST("dev.know: an unanswered subject returns one unknown row") {
        struct fft_call c;

        fft_begin(&c);
        fft_input_str(&c, "subject", "no-such-subject");
        ASSERT(fft_run(&c));
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        ASSERT(fft_bool(&c, "unknown"));
        ASSERT_EQ(fft_int(&c, "row_count"), (int64_t)1);
        ASSERT_STR_EQ(fft_row_str(&c, 0, "confidence"), "unknown");
        ASSERT(!fft_bool(&c, "truncated"));
        fft_end(&c);
        PASS();
    }

    TEST("dev.know: no subject, and a relation outside the vocabulary, "
              "are both refused") {
        struct fft_call c;

        fft_begin(&c);
        ASSERT(fft_run(&c));
        ASSERT(c.reply.status != ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(c.reply.error.code, "SUBJECT_REQUIRED");
        fft_end(&c);

        fft_begin(&c);
        fft_input_str(&c, "subject", "lane");
        fft_input_str(&c, "relation", "require");
        ASSERT(fft_run(&c));
        ASSERT(c.reply.status != ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(c.reply.error.code, "UNKNOWN_VOCABULARY");
        /* The refusal teaches the whole closed set rather than the miss. */
        ASSERT(strstr(c.reply.error.message, "requires") != NULL);
        fft_end(&c);
        PASS();
    }

    TEST("dev.know: a budget cut is typed, and still reports the total") {
        struct fft_call c;

        fft_begin(&c);
        fft_input_str(&c, "subject", "lane");
        fft_input_int(&c, "budget_bytes", 256);
        ASSERT(fft_run(&c));
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        ASSERT(fft_bool(&c, "truncated"));
        ASSERT_EQ(fft_int(&c, "row_count"), (int64_t)1);
        ASSERT(fft_int(&c, "total") > fft_int(&c, "row_count"));
        ASSERT_EQ(fft_int(&c, "budget_bytes"), (int64_t)256);
        fft_end(&c);
        PASS();
    }

_test_next:;
    return failures;
}

/* json_copy packs this one-field object to capacity one. The next append
 * must therefore enter the checked json_children allocation path. */
static bool fft_compact_input(struct fft_call *c)
{
    struct json_value packed;
    json_init(&packed);
    json_copy(&packed, &c->input);
    json_free(&c->input);
    c->input = packed;
    return c->input.num_children == 1 && c->input.children_cap == 1 &&
        strcmp(json_get_str(json_get(&c->input, "subject")),
               "test_boot_phase") == 0;
}

static int fft_setup_failure_test(void)
{
    int failures = 0;

    TEST("dev.know: failed relation setup never invokes the leaf") {
        struct fft_call c;
        size_t baseline = json_test_live_blocks();
        fft_begin(&c);
        fft_input_str(&c, "subject", "test_boot_phase");
        bool prepared = fft_compact_input(&c);
        zcl_alloc_fault_fail_next("json_children");
        fft_input_str(&c, "relation", "trap_signature");
        bool consumed = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        bool ran = fft_run(&c);
        size_t after_run = json_test_live_blocks();
        fft_end(&c);
        ASSERT(prepared);
        ASSERT(consumed);
        ASSERT(!ran);
        ASSERT(c.setup_error != NULL);
        ASSERT_STR_EQ(c.setup_error, "relation");
        ASSERT_EQ(c.invocations, 0u);
        ASSERT_EQ(after_run, baseline);
        ASSERT_EQ(json_test_live_blocks(), baseline);
        PASS();
    }

_test_next:;
    return failures;
}

static int test_fleet_historical_limits(void)
{
    int failures = 0;
    static const char *const subjects[] = {"train", "box", "muse"};
    static const char *const objects[] = {"four-lanes", "one-proof", "finisher"};

    TEST("fleet_facts: old fleet limits are observations, not current authority") {
        for (size_t i = 0; i < sizeof(subjects) / sizeof(subjects[0]); i++) {
            struct zcl_fleet_facts_answer_v1 answer;
            bool found = false;
            ASSERT(zcl_fleet_facts_query(subjects[i], NULL, NULL,
                                        ZCL_FLEET_FACTS_MAX_ROWS, &answer));
            ASSERT(!answer.unknown);
            for (size_t j = 0; j < answer.row_count; j++) {
                const struct zcl_fleet_fact_v1 *row = &answer.rows[j];
                if (strcmp(row->object, objects[i]) != 0)
                    continue;
                ASSERT(row->confidence == ZCL_FLEET_CONFIDENCE_OBSERVED);
                ASSERT_STR_EQ(row->context, "observation");
                ASSERT(strstr(row->why, "Historical 2026-09-03") != NULL);
                found = true;
            }
            ASSERT(found);
        }
        PASS();
    }

    TEST("fleet_facts: watcher diagnosis requires native scoped stop authority") {
        struct zcl_fleet_facts_answer_v1 answer;
        ASSERT(zcl_fleet_facts_query("proof-lock", "trap_signature", NULL,
                                    ZCL_FLEET_FACTS_MAX_ROWS, &answer));
        ASSERT_EQ(answer.row_count, (size_t)1);
        ASSERT(strstr(answer.rows[0].why, "lockfile is not ownership evidence") != NULL);
        ASSERT(strstr(answer.rows[0].why, "dev.loop.stop") != NULL);
        ASSERT(strstr(answer.rows[0].why, "kill by exact pid") == NULL);
        PASS();
    }

_test_next:;
    return failures;
}

static bool fft_row_untouched(const struct zcl_fleet_fact_v1 *row)
{
    struct zcl_fleet_fact_v1 poison;

    memset(&poison, 0xa5, sizeof(poison));
    return memcmp(row, &poison, sizeof(poison)) == 0;
}

static bool fft_answer_untouched(const struct zcl_fleet_facts_answer_v1 *answer)
{
    struct zcl_fleet_facts_answer_v1 poison;

    memset(&poison, 0xa5, sizeof(poison));
    return memcmp(answer, &poison, sizeof(poison)) == 0;
}

static int test_fleet_facts_make_observed(void)
{
    int failures = 0;
    char oversized[ZCL_FLEET_FACTS_TOKEN_CAP + 1];
    char oversized_why[ZCL_FLEET_FACTS_WHY_CAP + 1];
    struct zcl_fleet_fact_v1 row, again;
    const char del_byte[] = {'h', 'a', 's', '\x7f', 'd', 'e', 'l', '\0'};
    const char *const bad_tokens[] = {"", "has\nnewline", del_byte, "\x01"};
    const char *bad_subjects[] = {NULL, "", "train", "train", "train"};
    const char *bad_relations[] = {"requires", NULL, "", "requires", "requires"};
    const char *bad_objects[] = {"lint-fast-green", "lint-fast-green",
                                 "lint-fast-green", NULL, "lint-fast-green"};
    const char *bad_contexts[] = {"doctrine", "doctrine", "doctrine",
                                  "doctrine", "doctrine"};
    const char *bad_whys[] = {"runtime gate receipt", "runtime gate receipt",
                              "runtime gate receipt", "runtime gate receipt",
                              NULL};

    memset(oversized, 'a', sizeof(oversized) - 1u);
    oversized[sizeof(oversized) - 1u] = '\0';
    memset(oversized_why, 'b', sizeof(oversized_why) - 1u);
    oversized_why[sizeof(oversized_why) - 1u] = '\0';

    TEST("fleet_facts: make_observed mints a canonical OBSERVED row") {
        memset(&row, 0xa5, sizeof(row));
        ASSERT(zcl_fleet_fact_make_observed("slice97", "measured_as",
                                            "gate-green", "observation",
                                            "runtime gate receipt", &row));
        ASSERT(row.confidence == ZCL_FLEET_CONFIDENCE_OBSERVED);
        ASSERT_STR_EQ(row.subject, "slice97");
        ASSERT_STR_EQ(row.relation, "measured_as");
        ASSERT_STR_EQ(row.object, "gate-green");
        ASSERT_STR_EQ(row.context, "observation");
        ASSERT_STR_EQ(row.why, "runtime gate receipt");
        ASSERT(fft_root_matches(&row));
        ASSERT(zcl_fleet_fact_make_observed("slice97", "measured_as",
                                            "gate-green", "observation",
                                            "a different why", &again));
        ASSERT_STR_EQ(row.provenance, again.provenance);
        ASSERT(again.confidence == ZCL_FLEET_CONFIDENCE_OBSERVED);
        ASSERT(zcl_fleet_fact_make_observed(row.subject, row.relation,
                                            row.object, row.context, row.why,
                                            &row));
        ASSERT_STR_EQ(row.subject, "slice97");
        ASSERT_STR_EQ(row.relation, "measured_as");
        ASSERT_STR_EQ(row.object, "gate-green");
        ASSERT_STR_EQ(row.context, "observation");
        ASSERT_STR_EQ(row.why, "runtime gate receipt");
        ASSERT(row.confidence == ZCL_FLEET_CONFIDENCE_OBSERVED);
        ASSERT(fft_root_matches(&row));
        PASS();
    }

    TEST("fleet_facts: make_observed refuses a bad token without writing") {
        for (size_t i = 0; i < sizeof(bad_tokens) / sizeof(bad_tokens[0]); i++) {
            memset(&row, 0xa5, sizeof(row));
            ASSERT(!zcl_fleet_fact_make_observed(bad_tokens[i], "requires",
                                                 "lint-fast-green", "doctrine",
                                                 "runtime gate receipt", &row));
            ASSERT(fft_row_untouched(&row));
            memset(&row, 0xa5, sizeof(row));
            ASSERT(!zcl_fleet_fact_make_observed("train", bad_tokens[i],
                                                 "lint-fast-green", "doctrine",
                                                 "runtime gate receipt", &row));
            ASSERT(fft_row_untouched(&row));
        }
        memset(&row, 0xa5, sizeof(row));
        ASSERT(!zcl_fleet_fact_make_observed(oversized, "requires",
                                             "lint-fast-green", "doctrine",
                                             "runtime gate receipt", &row));
        ASSERT(fft_row_untouched(&row));
        memset(&row, 0xa5, sizeof(row));
        ASSERT(!zcl_fleet_fact_make_observed("train", "requires",
                                             "lint-fast-green", "doctrine",
                                             oversized_why, &row));
        ASSERT(fft_row_untouched(&row));
        memset(&row, 0xa5, sizeof(row));
        ASSERT(!zcl_fleet_fact_make_observed("train", "requires",
                                             "lint-fast-green", "doctrine",
                                             "", &row));
        ASSERT(fft_row_untouched(&row));
        ASSERT(!zcl_fleet_fact_make_observed("train", "requires",
                                             "lint-fast-green", "doctrine",
                                             "runtime gate receipt", NULL));
        PASS();
    }

    TEST("fleet_facts: make_observed refuses a NULL argument without writing") {
        for (size_t i = 0; i < sizeof(bad_subjects) / sizeof(bad_subjects[0]); i++) {
            memset(&row, 0xa5, sizeof(row));
            ASSERT(!zcl_fleet_fact_make_observed(bad_subjects[i],
                                                 bad_relations[i],
                                                 bad_objects[i],
                                                 bad_contexts[i],
                                                 bad_whys[i], &row));
            ASSERT(fft_row_untouched(&row));
        }
        PASS();
    }

_test_next:;
    return failures;
}

static int test_fleet_facts_query_observed(void)
{
    int failures = 0;
    struct zcl_fleet_fact_v1 extra, dup, tampered, broken;
    struct zcl_fleet_facts_answer_v1 doctrine, merged, poison;

    TEST("fleet_facts: observed rows merge, dedup, and skip tampering") {
        struct zcl_fleet_facts_answer_v1 all;
        bool saw_extra = false;
        ASSERT(zcl_fleet_facts_query("train", "requires", NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &doctrine));
        ASSERT(!doctrine.unknown);
        ASSERT(doctrine.total >= 1);
        ASSERT(zcl_fleet_fact_make_observed(
            doctrine.rows[0].subject, doctrine.rows[0].relation,
            doctrine.rows[0].object, doctrine.rows[0].context,
            "reobserved the same doctrine tokens", &dup));
        ASSERT_STR_EQ(dup.provenance, doctrine.rows[0].provenance);
        ASSERT(zcl_fleet_fact_make_observed("train", "measured_as",
                                            "slice97-extra", "observation",
                                            "runtime gate receipt", &extra));
        ASSERT(zcl_fleet_facts_query_with_observed(
            "train", "requires", NULL, &dup, 1, ZCL_FLEET_FACTS_MAX_ROWS,
            &merged));
        ASSERT_EQ(merged.total, doctrine.total);
        ASSERT_EQ(merged.row_count, doctrine.row_count);
        ASSERT(!merged.truncated);
        ASSERT(merged.rows[0].confidence == ZCL_FLEET_CONFIDENCE_DOCTRINE);
        ASSERT(zcl_fleet_facts_query("train", NULL, NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &all));
        ASSERT(zcl_fleet_facts_query_with_observed(
            "train", NULL, NULL, &extra, 1, ZCL_FLEET_FACTS_MAX_ROWS,
            &merged));
        ASSERT_EQ(merged.total, all.total + 1u);
        ASSERT(!merged.unknown);
        for (size_t i = 0; i < merged.row_count; i++)
            if (strcmp(merged.rows[i].object, "slice97-extra") == 0)
                saw_extra = true;
        ASSERT(saw_extra);
        ASSERT(merged.rows[merged.row_count - 1].confidence ==
               ZCL_FLEET_CONFIDENCE_OBSERVED);
        tampered = extra;
        tampered.provenance[0] =
            (char)(tampered.provenance[0] == 'a' ? 'b' : 'a');
        /* Subject matches the ask, so a dropped check would return the row. */
        ASSERT(zcl_fleet_facts_query_with_observed(
            "train", NULL, NULL, &tampered, 1,
            ZCL_FLEET_FACTS_MAX_ROWS, &merged));
        ASSERT(!merged.unknown);
        ASSERT_EQ(merged.total, all.total);
        for (size_t i = 0; i < merged.row_count; i++)
            ASSERT(strcmp(merged.rows[i].object, "slice97-extra") != 0);
        broken = extra;
        memset(broken.subject, 'x', sizeof(broken.subject));
        ASSERT(zcl_fleet_facts_query_with_observed(
            "slice97-absent", NULL, NULL, &broken, 1,
            ZCL_FLEET_FACTS_MAX_ROWS, &merged));
        ASSERT(merged.unknown);
        broken = extra;
        memset(broken.provenance, 'c', sizeof(broken.provenance));
        ASSERT(zcl_fleet_facts_query_with_observed(
            "train", NULL, NULL, &broken, 1,
            ZCL_FLEET_FACTS_MAX_ROWS, &merged));
        ASSERT(!merged.unknown);
        ASSERT_EQ(merged.total, all.total);
        for (size_t i = 0; i < merged.row_count; i++)
            ASSERT(strcmp(merged.rows[i].object, "slice97-extra") != 0);
        PASS();
    }

    TEST("fleet_facts: observed query reports the cut and the empty ask") {
        size_t wide_total = 0;
        ASSERT(zcl_fleet_facts_query("train", NULL, NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &doctrine));
        wide_total = doctrine.total;
        ASSERT(zcl_fleet_fact_make_observed("train", "measured_as",
                                            "slice97-extra", "observation",
                                            "runtime gate receipt", &extra));
        ASSERT(zcl_fleet_facts_query_with_observed(
            "train", NULL, NULL, &extra, 1, 1, &merged));
        ASSERT_EQ(merged.row_count, (size_t)1);
        ASSERT_EQ(merged.total, wide_total + 1u);
        ASSERT(merged.truncated);
        ASSERT(!merged.unknown);
        ASSERT(zcl_fleet_facts_query_with_observed(
            "slice97-absent", NULL, NULL, NULL, 0,
            ZCL_FLEET_FACTS_MAX_ROWS, &merged));
        ASSERT(merged.unknown);
        ASSERT_EQ(merged.total, (size_t)1);
        ASSERT_STR_EQ(merged.rows[0].subject, "slice97-absent");
        ASSERT_EQ(merged.rows[0].provenance[0], '0');
        memset(&poison, 0xa5, sizeof(poison));
        ASSERT(!zcl_fleet_facts_query_with_observed(NULL, NULL, NULL, NULL, 0,
                                                    8, &poison));
        ASSERT(fft_answer_untouched(&poison));
        memset(&poison, 0xa5, sizeof(poison));
        ASSERT(!zcl_fleet_facts_query_with_observed("", NULL, NULL, NULL, 0,
                                                    8, &poison));
        ASSERT(fft_answer_untouched(&poison));
        memset(&poison, 0xa5, sizeof(poison));
        ASSERT(!zcl_fleet_facts_query_with_observed("train", NULL, NULL, NULL,
                                                    1, 8, &poison));
        ASSERT(fft_answer_untouched(&poison));
        ASSERT(!zcl_fleet_facts_query_with_observed("train", NULL, NULL, NULL,
                                                    0, 8, NULL));
        PASS();
    }

    TEST("fleet_facts: duplicates omitted past max_rows count once") {
        struct zcl_fleet_fact_v1 dups[2];
        size_t wide_total = 0;

        ASSERT(zcl_fleet_facts_query("train", NULL, NULL,
                                     ZCL_FLEET_FACTS_MAX_ROWS, &doctrine));
        wide_total = doctrine.total;
        ASSERT(wide_total >= 1u);
        ASSERT(zcl_fleet_fact_make_observed("train", "measured_as",
                                            "slice97-capped", "observation",
                                            "runtime gate receipt", &dups[0]));
        dups[1] = dups[0];
        ASSERT(zcl_fleet_facts_query_with_observed(
            "train", NULL, NULL, dups, 2, 1, &merged));
        ASSERT_EQ(merged.row_count, (size_t)1);
        ASSERT_EQ(merged.total, wide_total + 1u);
        ASSERT(merged.truncated);
        ASSERT(strcmp(merged.rows[0].object, "slice97-capped") != 0);
        PASS();
    }

_test_next:;
    return failures;
}

int test_fleet_facts(void)
{
    int failures = 0;
    failures += test_fleet_facts_table();
    failures += test_fleet_facts_traps();
    failures += test_fleet_facts_leaf();
    failures += fft_setup_failure_test();
    failures += test_fleet_historical_limits();
    failures += test_fleet_facts_make_observed();
    failures += test_fleet_facts_query_observed();
    return failures;
}
