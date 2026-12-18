/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove the capability census derives uses, tests, duplicates, gaps,
 * packages, and source identity from a bounded source fixture. */

#include "test/test_core.h"
#include "codeindex/codeindex_inventory.h"
#include "codeindex/codeindex_inventory_render.h"
#include "codeindex/codeindex_semantic_candidate.h"
#include "codeindex/codeindex_vector_hint.h"
#include "fingerprint/fingerprint.h"
#include "fingerprint/fp_runtime.h"
#include "test/code_inventory_semantic_fixture.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#define CI_FIX "test-tmp/code-inventory-fixture"
#define CI_INCLUDE_FIX "test-tmp/code-inventory-include-fixture"
#define CI_INCLUDE_A CI_INCLUDE_FIX "/platform/modules/demo/include/a/shared.h"
#define CI_INCLUDE_B CI_INCLUDE_FIX "/platform/modules/demo/include/b/shared.h"
#define CI_INCLUDE_U CI_INCLUDE_FIX "/platform/modules/demo/include/demo/unique.h"
#define CI_INCLUDE_B_TEXT "int include_probe_b(void);\n"

_Static_assert(ZCL_CODE_SEMANTIC_MIN_DISTINCT == FP_REPORT_MIN_DISTINCT,
               "semantic candidate and fingerprint sample floors drifted");

static int ci_failures;

#define CI_ASSERT(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "  code_inventory: FAIL %s:%d: %s\n", \
                __FILE__, __LINE__, #expr); \
        ci_failures++; \
    } \
} while (0)

static bool ci_write(const char *path, const char *text)
{
    FILE *out = fopen(path, "wb");
    if (!out) return false;
    size_t len = strlen(text);
    bool ok = fwrite(text, 1, len, out) == len && fclose(out) == 0;
    return ok;
}

static bool ci_copy(const char *source_path, const char *destination_path)
{
    FILE *source = fopen(source_path, "rb");
    FILE *destination;
    unsigned char block[4096];
    size_t got;
    bool ok = source != NULL;
    if (!ok) return false;
    destination = fopen(destination_path, "wb");
    if (!destination) {
        fclose(source);
        return false;
    }
    while ((got = fread(block, 1, sizeof(block), source)) != 0)
        if (fwrite(block, 1, got, destination) != got) {
            ok = false;
            break;
        }
    if (ferror(source)) ok = false;
    if (fclose(source) != 0) ok = false;
    if (fclose(destination) != 0) ok = false;
    return ok;
}

static bool ci_test_room_fixture(void)
{
    if (system("mkdir -p " CI_FIX "/platform/modules/demo/tests "
               CI_FIX "/engine/modules/demo/tests "
               CI_FIX "/platform/modules/demo/tests_extra") != 0)
        return false;
    return ci_write(CI_FIX "/platform/modules/demo/tests/socket_windows_acceptance.c",
        "#include \"demo/demo.h\"\n"
        "int module_probe(void) { return demo_stub(1); }\n") &&
        ci_write(CI_FIX "/engine/modules/demo/tests/acceptance.c",
        "#include \"demo/demo.h\"\n"
        "int authority_probe(void) { return demo_stub(2); }\n") &&
        ci_write(CI_FIX "/platform/modules/demo/src/ordinary.c",
        "#include \"demo/demo.h\"\n"
        "int ordinary_probe(void) { return demo_stub(3); }\n") &&
        ci_write(CI_FIX "/platform/modules/demo/src/latest_tests.c",
        "#include \"demo/demo.h\"\n"
        "int substring_probe(void) { return demo_stub(4); }\n") &&
        ci_write(CI_FIX "/platform/modules/demo/tests_extra/probe.c",
        "#include \"demo/demo.h\"\n"
        "int segment_probe(void) { return demo_stub(5); }\n");
}

static bool ci_app_fixture(void)
{
    if (system("mkdir -p " CI_FIX "/apps/z23android/include/demo "
               CI_FIX "/apps/z23android/src") != 0) return false;
    return ci_write(CI_FIX "/apps/z23android/include/demo/demo.h",
        "/* purpose: Standalone app API, not node capability evidence. */\n"
        "int android_demo(void);\n") &&
        ci_write(CI_FIX "/apps/z23android/src/demo.c",
        "#include \"demo/demo.h\"\n"
        "int android_demo(void) { return 0; }\n");
}

static bool ci_fixture(void)
{
    if (system("rm -rf " CI_FIX " && mkdir -p "
               CI_FIX "/platform/modules/demo/include/demo "
               CI_FIX "/platform/modules/demo/include/test "
               CI_FIX "/platform/modules/demo/src "
               CI_FIX "/tests/harness/src "
               CI_FIX "/build/obj/epochs/"
                      "1111111111111111111111111111111111111111111111111111111111111111 "
               CI_FIX "/contexts/commons/packages/zmini/include/zmini "
               CI_FIX "/contexts/commons/packages/zmini/src "
               CI_FIX "/tools/dev "
               CI_FIX "/tools/lint") != 0) return false;
    bool ok = ci_write(CI_FIX "/platform/modules/demo/include/demo/demo.h",
        "/* purpose: Validate demo values for the fixture. */\n"
        "#ifndef DEMO_H\n#define DEMO_H\n#include <stdbool.h>\n"
        "/** Must reject zero and return true only for valid even values. */\n"
        "bool demo_validate(int value);\n"
        "/** Must reject invalid values; this declaration is not proof. */\n"
        "bool demo_stub(int value);\n"
        "/** Must validate the selected platform implementation. */\n"
        "bool demo_platform(int value);\n"
        "static inline int local_pick(int value) { return value + 1; }\n"
        "int demo_use_local(int value);\n"
        "enum demo_mode { DEMO_MODE_OFF, DEMO_MODE_ON };\n"
        "enum demo_mode demo_mode_of(int value);\n#endif\n") &&
        ci_write(CI_FIX "/platform/modules/demo/include/demo/other.h",
        "/* purpose: Exercise a same-named, path-distinct inline. */\n"
        "#ifndef OTHER_H\n#define OTHER_H\n#include <stdbool.h>\n"
        "static inline int local_pick(int value) { return value - 1; }\n"
        "int other_use_local(int value);\n#endif\n") &&
        ci_write(CI_FIX "/platform/modules/demo/src/demo.c",
        "#include \"demo/demo.h\"\n"
        "bool demo_validate(int value)\n{\n"
        "    if (value <= 0) return false;\n"
        "    if (value > 1000) return false;\n"
        "    return (value % 2) == 0;\n}\n"
        "bool demo_stub(int value)\n{\n"
        "    (void)value;\n    return true;\n}\n"
        "#if defined(_WIN32)\n"
        "bool demo_platform(int value) { (void)value; return true; }\n"
        "#else\n"
        "bool demo_platform(int value) { return value > 0; }\n"
        "#endif\n"
        "int demo_use_local(int value) { return local_pick(value); }\n"
        "enum demo_mode demo_mode_of(int value)\n{\n"
        "    return value > 0 ? DEMO_MODE_ON : DEMO_MODE_OFF;\n}\n"
        "static int alpha_one(int value)\n{\n"
        "    int result = first_call(value, 7);\n"
        "    if (result < 0) return result;\n"
        "    result = second_call(result, value);\n"
        "    if (result == 0) return first_call(value, 7);\n"
        "    if (result > value) result = second_call(result, 7);\n"
        "    return result + 7;\n}\n") &&
        ci_write(CI_FIX "/platform/modules/demo/src/copy.c",
        "#include \"demo/other.h\"\n"
        "bool demo_validate_copy(int value)\n{\n"
        "    if (value <= 0) return false;\n"
        "    if (value > 1000) return false;\n"
        "    return (value % 2) == 0;\n}\n"
        "int other_use_local(int value) { return local_pick(value); }\n"
        "static int alpha_two(int item)\n{\n"
        "    int answer = other_call(item, 9);\n"
        "    if (answer < 0) return answer;\n"
        "    answer = final_call(answer, item);\n"
        "    if (answer == 0) return other_call(item, 9);\n"
        "    if (answer > item) answer = final_call(answer, 9);\n"
        "    return answer + 9;\n}\n") &&
        ci_write(CI_FIX "/tests/harness/src/test_fixture.c",
        "#include \"demo/demo.h\"\n"
        "int test_code_inventory_fixture(void)\n{\n"
        "    return demo_validate(2) && demo_use_local(2) == 3 &&\n"
        "        demo_mode_of(2) == DEMO_MODE_ON ? 0 : 1;\n}\n") &&
        ci_write(CI_FIX "/contexts/commons/packages/zmini/include/zmini/zmini.h",
        "/* purpose: Tiny package fixture. */\n"
        "#ifndef ZMINI_H\n#define ZMINI_H\n"
        "int zmini_add(int a, int b);\n#endif\n") &&
        ci_write(CI_FIX "/contexts/commons/packages/zmini/src/zmini.c",
        "#include \"zmini/zmini.h\"\n"
        "int zmini_add(int a, int b) { return a + b; }\n") &&
        ci_write(CI_FIX "/tools/dev/test_group_catalog.def",
        "/* Include with ZCL_TEST_GROUP(name) and ZCL_SPEC_GROUP(name). */\n"
        "ZCL_TEST_GROUP(code_inventory_fixture)\n"
        "ZCL_TEST_GROUP(generated_fixture)\n") &&
        ci_write(CI_FIX "/build/obj/.current-epoch",
        "1111111111111111111111111111111111111111111111111111111111111111\n") &&
        ci_write(CI_FIX "/build/obj/epochs/"
                        "1111111111111111111111111111111111111111111111111111111111111111/"
                        "code_inventory_semantic_fixture.d",
        "build/obj/code_inventory_semantic_fixture.o: "
        "platform/modules/demo/src/code_inventory_semantic_fixture.c "
        "platform/modules/demo/include/test/code_inventory_semantic_fixture.h\n") &&
        ci_write(CI_FIX "/tools/lint/arm_symbol_single_baseline.txt",
        "# z23-generated-artifact: zcl.generated_artifact.v1\n"
        "# artifact-id: zcl.arm_symbol_single_baseline.v1\n"
        "# asserts: multi_arm_definition(path,symbol)\n"
        "# generated-by: build/bin/z23-lint check-arm-symbol-single\n"
        "# regenerate: ZCL_LINT_MODE=UPDATE build/bin/z23-lint check-arm-symbol-single\n"
        "platform/modules/demo/src/demo.c\tdemo_platform\n");
    if (!ok) return false;
    return ci_copy("tests/harness/include/test/code_inventory_semantic_fixture.h",
                   CI_FIX "/platform/modules/demo/include/test/"
                          "code_inventory_semantic_fixture.h") &&
           ci_copy("tests/harness/src/code_inventory_semantic_fixture.c",
                   CI_FIX "/platform/modules/demo/src/"
                          "code_inventory_semantic_fixture.c") &&
           ci_copy("tests/harness/src/code_inventory_semantic_fixture.c",
                   CI_FIX "/tests/harness/src/"
                          "code_inventory_semantic_fixture.c");
}

static const struct ci_inventory_capability *ci_cap(
    const struct ci_inventory_report *report, const char *header)
{
    for (int i = 0; i < report->capability_count; i++)
        if (strcmp(report->capabilities[i].header, header) == 0)
            return &report->capabilities[i];
    return NULL;
}

static const struct ci_inventory_symbol *ci_symbol(
    const struct ci_inventory_report *report,
    const struct ci_inventory_capability *cap, const char *name)
{
    if (!cap) return NULL;
    for (int i = 0; i < cap->symbol_count; i++) {
        const struct ci_inventory_symbol *symbol =
            &report->symbols[cap->symbol_offset + i];
        if (strcmp(symbol->name, name) == 0) return symbol;
    }
    return NULL;
}

enum ci_semantic_kat_evidence {
    CI_SEMANTIC_KAT_MISMATCH = 0,
    CI_SEMANTIC_KAT_MATCH = 1,
    CI_SEMANTIC_KAT_UNKNOWN = 2,
    CI_SEMANTIC_KAT_MODEL_HINT = 3,
};

struct ci_semantic_kat_runtime {
    uint64_t h1;
    uint64_t h2;
    uint32_t distinct;
};

struct ci_semantic_kat_graph {
    bool known;
    char fingerprint[1024];
};

struct ci_semantic_kat_row {
    const char *left;
    const char *right;
    enum ci_semantic_kat_evidence exact;
    enum ci_semantic_kat_evidence alpha;
    enum ci_semantic_kat_evidence shape;
    enum ci_semantic_kat_evidence graph;
    enum ci_semantic_kat_evidence runtime_a;
    enum ci_semantic_kat_evidence runtime_b;
    enum ci_semantic_kat_evidence vector;
    uint8_t candidate;
    uint32_t distinct_a_left;
    uint32_t distinct_a_right;
    uint32_t distinct_b_left;
    uint32_t distinct_b_right;
    const char *proof_needed;
    unsigned action_count;
    unsigned merge_authorizations;
    unsigned delete_authorizations;
};

static bool ci_pair_names(const char *a, const char *b,
                          const char *left, const char *right)
{
    return (strcmp(a, left) == 0 && strcmp(b, right) == 0) ||
           (strcmp(a, right) == 0 && strcmp(b, left) == 0);
}

static enum ci_semantic_kat_evidence ci_duplicate_evidence(
    const struct ci_inventory_report *report, const char *left,
    const char *right, enum ci_inventory_duplicate_kind kind)
{
    for (int i = 0; i < report->duplicate_count; i++) {
        const struct ci_inventory_duplicate *duplicate =
            &report->duplicates[i];
        if (duplicate->kind == kind &&
            ci_pair_names(duplicate->symbol_a, duplicate->symbol_b,
                          left, right))
            return CI_SEMANTIC_KAT_MATCH;
    }
    return CI_SEMANTIC_KAT_MISMATCH;
}

static const struct fp_candidate *ci_fp_candidate(
    const struct fp_candidate *candidates, long count, const char *name)
{
    for (long i = 0; i < count; i++)
        if (strcmp(candidates[i].name, name) == 0) return &candidates[i];
    return NULL;
}

static enum ci_semantic_kat_evidence ci_shape_evidence(
    const struct fp_candidate *left, const struct fp_candidate *right)
{
    if (!left || !right) return CI_SEMANTIC_KAT_UNKNOWN;
    return left->shape == right->shape &&
                   strcmp(left->shape_text, right->shape_text) == 0
               ? CI_SEMANTIC_KAT_MATCH
               : CI_SEMANTIC_KAT_MISMATCH;
}

static int ci_text_compare(const void *left, const void *right)
{
    return strcmp((const char *)left, (const char *)right);
}

static bool ci_graph_fingerprint(struct codeindex *index, const char *name,
                                 struct ci_semantic_kat_graph *out)
{
    struct ci_symbol symbol;
    struct ci_ref refs[16];
    char identities[16][512];
    bool found = false;
    int count;
    int identities_count = 0;
    size_t used = 0;
    memset(out, 0, sizeof(*out));
    if (!codeindex_symbol(index, name, &symbol, &found) || !found)
        return false;
    count = codeindex_callees_for_symbol(index, &symbol, refs, 16);
    if (count < 0) return false;
    if (count == 16) return true;
    for (int i = 0; i < count; i++) {
        struct ci_symbol callee;
        bool callee_found = false;
        if (!codeindex_symbol(index, refs[i].callee, &callee,
                              &callee_found))
            return false;
        if (!callee_found || codeindex_symbol_record_id(
                &callee, identities[identities_count],
                sizeof(identities[identities_count])) < 0)
            return true;
        identities_count++;
    }
    qsort(identities, (size_t)identities_count, sizeof(identities[0]),
          ci_text_compare);
    for (int i = 0; i < identities_count; i++) {
        int written;
        if (i != 0 && strcmp(identities[i - 1], identities[i]) == 0)
            continue;
        written = snprintf(out->fingerprint + used,
                           sizeof(out->fingerprint) - used, "%s%s",
                           used == 0 ? "" : ";", identities[i]);
        if (written < 0 || (size_t)written >=
                            sizeof(out->fingerprint) - used)
            return true;
        used += (size_t)written;
    }
    out->known = true;
    return true;
}

static enum ci_semantic_kat_evidence ci_graph_evidence(
    const struct ci_semantic_kat_graph *left,
    const struct ci_semantic_kat_graph *right)
{
    if (!left->known || !right->known) return CI_SEMANTIC_KAT_UNKNOWN;
    return strcmp(left->fingerprint, right->fingerprint) == 0
               ? CI_SEMANTIC_KAT_MATCH
               : CI_SEMANTIC_KAT_MISMATCH;
}

typedef uint64_t (*ci_semantic_kat_fn)(uint64_t);

static void ci_runtime_fingerprint(ci_semantic_kat_fn function,
                                   uint64_t shape, uint32_t iterations,
                                   uint64_t salt,
                                   struct ci_semantic_kat_runtime *out)
{
    struct fp_acc accumulator;
    uint64_t seen[128];
    uint32_t seen_count = 0;
    fp_acc_init(&accumulator, shape);
    for (uint32_t iteration = 0; iteration < iterations; iteration++) {
        struct fp_rng random;
        uint64_t input;
        uint32_t seen_at;
        fp_rng_seed(&random, shape, iteration, salt);
        input = fp_rng_scalar(&random, (unsigned)sizeof(input), iteration, 0u);
        accumulator.cur = UINT64_C(0x9E3779B97F4A7C15);
        fp_acc_u64(&accumulator, 0u, function(input));
        for (seen_at = 0; seen_at < seen_count; seen_at++)
            if (seen[seen_at] == accumulator.cur) break;
        if (seen_at == seen_count && seen_count < 128u)
            seen[seen_count++] = accumulator.cur;
    }
    out->h1 = accumulator.h1;
    out->h2 = accumulator.h2;
    out->distinct = seen_count;
}

static enum ci_semantic_kat_evidence ci_runtime_evidence(
    const struct ci_semantic_kat_runtime *left,
    const struct ci_semantic_kat_runtime *right)
{
    return left->h1 == right->h1 && left->h2 == right->h2
               ? CI_SEMANTIC_KAT_MATCH
               : CI_SEMANTIC_KAT_MISMATCH;
}

static void ci_semantic_root(uint8_t out[32], uint8_t first)
{
    for (size_t i = 0; i < 32; i++) out[i] = (uint8_t)(first + i);
}

static bool ci_semantic_model_hint(void)
{
    struct zcl_code_embedding_profile_v1 profile;
    struct zcl_code_embedding_vector_v1 vectors[2];
    struct zcl_code_embedding_segment_v1 segment;
    static const int8_t values[2][4] = {
        { -7, 3, 11, 29 },
        { -7, 3, 11, 29 },
    };
    memset(&profile, 0, sizeof(profile));
    profile.schema_version = ZCL_CODE_EMBEDDING_PROFILE_VERSION;
    profile.evidence_kind = ZCL_CODE_HINT_EVIDENCE_MODEL_HINT;
    profile.metric = ZCL_CODE_EMBEDDING_METRIC_INTEGER_DOT;
    profile.quantizer = ZCL_CODE_EMBEDDING_QUANTIZER_SIGNED_INT8;
    profile.dimension = 4;
    ci_semantic_root(profile.projection_root, 0x01);
    ci_semantic_root(profile.tokenizer_root, 0x11);
    ci_semantic_root(profile.preprocessing_root, 0x21);
    ci_semantic_root(profile.model_root, 0x31);
    ci_semantic_root(profile.weights_root, 0x41);
    ci_semantic_root(profile.license_root, 0x51);
    ci_semantic_root(profile.rights_root, 0x61);
    ci_semantic_root(profile.accepted_runner_root, 0x71);
    ci_semantic_root(profile.accepted_action_root, 0x81);
    ci_semantic_root(profile.reproducibility_root, 0x91);

    memset(vectors, 0, sizeof(vectors));
    ci_semantic_root(vectors[0].entity_root, 0x02);
    ci_semantic_root(vectors[0].concept_card_root, 0x22);
    ci_semantic_root(vectors[0].span_root, 0x42);
    vectors[0].values = values[0];
    ci_semantic_root(vectors[1].entity_root, 0x82);
    ci_semantic_root(vectors[1].concept_card_root, 0xa2);
    ci_semantic_root(vectors[1].span_root, 0xc2);
    vectors[1].values = values[1];

    memset(&segment, 0, sizeof(segment));
    segment.schema_version = ZCL_CODE_EMBEDDING_SEGMENT_VERSION;
    segment.evidence_kind = ZCL_CODE_HINT_EVIDENCE_MODEL_HINT;
    segment.metric = ZCL_CODE_EMBEDDING_METRIC_INTEGER_DOT;
    segment.quantizer = ZCL_CODE_EMBEDDING_QUANTIZER_SIGNED_INT8;
    segment.dimension = 4;
    segment.vector_count = 2;
    segment.row_bytes = ZCL_CODE_EMBEDDING_ROW_ROOT_BYTES + 4u;
    segment.payload_bytes = segment.row_bytes * segment.vector_count;
    ci_semantic_root(segment.corpus_root, 0x03);
    ci_semantic_root(segment.source_root, 0x13);
    ci_semantic_root(segment.universe_root, 0x23);
    ci_semantic_root(segment.concept_card_set_root, 0x33);
    ci_semantic_root(segment.context_root, 0x43);
    ci_semantic_root(segment.coverage_root, 0x53);
    segment.vectors = vectors;
    if (zcl_code_embedding_profile_v1_root(&profile, segment.profile_root) !=
            ZCL_CODE_VECTOR_HINT_OK ||
        zcl_code_embedding_payload_v1_root(
            segment.dimension, vectors, segment.vector_count,
            segment.payload_root) != ZCL_CODE_VECTOR_HINT_OK ||
        zcl_code_embedding_segment_v1_validate(&segment) !=
            ZCL_CODE_VECTOR_HINT_OK ||
        zcl_code_embedding_segment_v1_validate_profile(&segment, &profile) !=
            ZCL_CODE_VECTOR_HINT_OK)
        return false;
    return profile.evidence_kind == ZCL_CODE_HINT_EVIDENCE_MODEL_HINT &&
           segment.evidence_kind == ZCL_CODE_HINT_EVIDENCE_MODEL_HINT &&
           memcmp(values[0], values[1], sizeof(values[0])) == 0;
}

static uint8_t ci_semantic_state(enum ci_semantic_kat_evidence evidence)
{
    switch (evidence) {
    case CI_SEMANTIC_KAT_MATCH:
        return ZCL_CODE_SEMANTIC_EVIDENCE_MATCH;
    case CI_SEMANTIC_KAT_MISMATCH:
        return ZCL_CODE_SEMANTIC_EVIDENCE_MISMATCH;
    case CI_SEMANTIC_KAT_UNKNOWN:
    case CI_SEMANTIC_KAT_MODEL_HINT:
        return ZCL_CODE_SEMANTIC_EVIDENCE_UNOBSERVED;
    }
    return ZCL_CODE_SEMANTIC_EVIDENCE_UNOBSERVED;
}

static uint8_t ci_candidate_verdict(
    const struct ci_semantic_kat_row *row)
{
    /* Classifier bridge only. Full roots, codec validation, canonical bytes,
     * and vector-normalized identity are covered by code_semantic_candidate. */
    struct zcl_code_semantic_candidate_v1 candidate = {
        .syntax_shape = ci_semantic_state(row->shape),
        .graph_depth1 = ci_semantic_state(row->graph),
        .behavior_a = ci_semantic_state(row->runtime_a),
        .behavior_b = ci_semantic_state(row->runtime_b),
        .vector_hint = row->vector == CI_SEMANTIC_KAT_MODEL_HINT
                           ? ZCL_CODE_SEMANTIC_VECTOR_MODEL_HINT
                           : ZCL_CODE_SEMANTIC_VECTOR_ABSENT,
        .behavior_a_left_distinct =
            row->runtime_a == CI_SEMANTIC_KAT_UNKNOWN
                ? 0 : row->distinct_a_left,
        .behavior_a_right_distinct =
            row->runtime_a == CI_SEMANTIC_KAT_UNKNOWN
                ? 0 : row->distinct_a_right,
        .behavior_b_left_distinct =
            row->runtime_b == CI_SEMANTIC_KAT_UNKNOWN
                ? 0 : row->distinct_b_left,
        .behavior_b_right_distinct =
            row->runtime_b == CI_SEMANTIC_KAT_UNKNOWN
                ? 0 : row->distinct_b_right,
    };
    uint8_t verdict = 0;
    if (zcl_code_semantic_candidate_v1_derive_verdict(
            &candidate, &verdict) != ZCL_CODE_SEMANTIC_CANDIDATE_OK)
        return 0;
    return verdict;
}

struct ci_semantic_kat_picks {
    const struct fp_candidate *loop;
    const struct fp_candidate *formula;
    const struct fp_candidate *changed;
    const struct fp_candidate *indirect;
};

static struct ci_semantic_kat_picks ci_semantic_pick(
    const struct fp_candidate *candidates, long count, const size_t *tally)
{
    struct ci_semantic_kat_picks picks = {0};
    if (count >= 0) {
        picks.loop = ci_fp_candidate(candidates, count, "ci_semantic_loop");
        picks.formula = ci_fp_candidate(candidates, count,
                                        "ci_semantic_formula");
        picks.changed = ci_fp_candidate(candidates, count,
                                        "ci_semantic_changed");
        picks.indirect = ci_fp_candidate(candidates, count,
                                         "ci_semantic_indirect");
    }
    CI_ASSERT(picks.loop != NULL);
    CI_ASSERT(picks.formula != NULL);
    CI_ASSERT(picks.changed != NULL);
    CI_ASSERT(picks.indirect == NULL);
    CI_ASSERT(tally[FP_V_FUNCTION_POINTER] >= 1u);
    return picks;
}

static void ci_semantic_load_graphs(struct codeindex *code_index,
                                    struct ci_semantic_kat_graph *loop,
                                    struct ci_semantic_kat_graph *formula,
                                    struct ci_semantic_kat_graph *changed,
                                    struct ci_semantic_kat_graph *indirect)
{
    CI_ASSERT(code_index != NULL);
    if (!code_index) return;
    CI_ASSERT(ci_graph_fingerprint(
        code_index, "ci_semantic_loop", loop));
    CI_ASSERT(ci_graph_fingerprint(
        code_index, "ci_semantic_formula", formula));
    CI_ASSERT(ci_graph_fingerprint(
        code_index, "ci_semantic_changed", changed));
    CI_ASSERT(ci_graph_fingerprint(
        code_index, "ci_semantic_indirect", indirect));
}

static void ci_semantic_fingerprint_pair(
    ci_semantic_kat_fn function, const struct fp_candidate *candidate,
    struct ci_semantic_kat_runtime *first,
    struct ci_semantic_kat_runtime *confirm)
{
    if (!candidate) return;
    ci_runtime_fingerprint(function, candidate->shape, FP_ITERATIONS, 0,
                           first);
    ci_runtime_fingerprint(function, candidate->shape,
                           FP_CONFIRM_ITERATIONS, FP_CONFIRM_SALT, confirm);
}

static enum ci_semantic_kat_evidence ci_runtime_pair_evidence(
    const struct fp_candidate *left, const struct fp_candidate *right,
    const struct ci_semantic_kat_runtime *a,
    const struct ci_semantic_kat_runtime *b)
{
    return left && right ? ci_runtime_evidence(a, b)
                         : CI_SEMANTIC_KAT_UNKNOWN;
}

static void ci_semantic_expect_loop_formula(
    const struct ci_semantic_kat_row *row)
{
    CI_ASSERT(row->exact == CI_SEMANTIC_KAT_MISMATCH);
    CI_ASSERT(row->alpha == CI_SEMANTIC_KAT_MISMATCH);
    CI_ASSERT(row->shape == CI_SEMANTIC_KAT_MATCH);
    CI_ASSERT(row->graph == CI_SEMANTIC_KAT_MATCH);
    CI_ASSERT(row->runtime_a == CI_SEMANTIC_KAT_MATCH);
    CI_ASSERT(row->runtime_b == CI_SEMANTIC_KAT_MATCH);
    CI_ASSERT(row->distinct_a_left >= FP_REPORT_MIN_DISTINCT);
    CI_ASSERT(row->distinct_a_right >= FP_REPORT_MIN_DISTINCT);
    CI_ASSERT(row->distinct_b_left >= FP_REPORT_MIN_DISTINCT);
    CI_ASSERT(row->distinct_b_right >= FP_REPORT_MIN_DISTINCT);
    CI_ASSERT(row->vector == CI_SEMANTIC_KAT_MODEL_HINT);
    CI_ASSERT(row->candidate == ZCL_CODE_SEMANTIC_VERDICT_CANDIDATE);
}

static void ci_semantic_expect_formula_changed(
    const struct ci_semantic_kat_row *row)
{
    CI_ASSERT(row->exact == CI_SEMANTIC_KAT_MISMATCH);
    CI_ASSERT(row->alpha == CI_SEMANTIC_KAT_MISMATCH);
    CI_ASSERT(row->shape == CI_SEMANTIC_KAT_MATCH);
    CI_ASSERT(row->graph == CI_SEMANTIC_KAT_MATCH);
    CI_ASSERT(row->runtime_a == CI_SEMANTIC_KAT_MISMATCH);
    CI_ASSERT(row->runtime_b == CI_SEMANTIC_KAT_MISMATCH);
    CI_ASSERT(row->vector == CI_SEMANTIC_KAT_MODEL_HINT);
    CI_ASSERT(row->candidate == ZCL_CODE_SEMANTIC_VERDICT_MISMATCH);
}

static void ci_semantic_expect_indirect(
    const struct ci_semantic_kat_row *row,
    const struct ci_semantic_kat_graph *indirect)
{
    CI_ASSERT(row->exact == CI_SEMANTIC_KAT_MISMATCH);
    CI_ASSERT(row->alpha == CI_SEMANTIC_KAT_MISMATCH);
    CI_ASSERT(row->shape == CI_SEMANTIC_KAT_UNKNOWN);
    CI_ASSERT(!indirect->known);
    CI_ASSERT(row->graph == CI_SEMANTIC_KAT_UNKNOWN);
    CI_ASSERT(row->runtime_a == CI_SEMANTIC_KAT_UNKNOWN);
    CI_ASSERT(row->runtime_b == CI_SEMANTIC_KAT_UNKNOWN);
    CI_ASSERT(row->vector == CI_SEMANTIC_KAT_MODEL_HINT);
    CI_ASSERT(row->candidate == ZCL_CODE_SEMANTIC_VERDICT_INCOMPLETE);
}

static void ci_semantic_expect_mutations(
    const struct ci_semantic_kat_row *rows)
{
    struct ci_semantic_kat_row mutation = rows[0];
    mutation.graph = CI_SEMANTIC_KAT_UNKNOWN;
    CI_ASSERT(ci_candidate_verdict(&mutation) ==
              ZCL_CODE_SEMANTIC_VERDICT_INCOMPLETE);
    mutation = rows[0];
    mutation.runtime_b = CI_SEMANTIC_KAT_UNKNOWN;
    CI_ASSERT(ci_candidate_verdict(&mutation) ==
              ZCL_CODE_SEMANTIC_VERDICT_INCOMPLETE);
    mutation = rows[0];
    mutation.vector = CI_SEMANTIC_KAT_UNKNOWN;
    CI_ASSERT(ci_candidate_verdict(&mutation) ==
              ZCL_CODE_SEMANTIC_VERDICT_CANDIDATE);
    mutation = rows[0];
    mutation.distinct_b_right = ZCL_CODE_SEMANTIC_MIN_DISTINCT - 1;
    CI_ASSERT(ci_candidate_verdict(&mutation) == 0);
    mutation = rows[1];
    mutation.vector = CI_SEMANTIC_KAT_MODEL_HINT;
    CI_ASSERT(ci_candidate_verdict(&mutation) ==
              ZCL_CODE_SEMANTIC_VERDICT_MISMATCH);
}

static void ci_semantic_expect_verdict_counts(
    const struct ci_semantic_kat_row *rows, size_t count)
{
    size_t verdict_counts[4] = {0};
    for (size_t i = 0; i < count; i++)
        if (rows[i].candidate < sizeof(verdict_counts) /
                                sizeof(verdict_counts[0]))
            verdict_counts[rows[i].candidate]++;
    CI_ASSERT(verdict_counts[ZCL_CODE_SEMANTIC_VERDICT_CANDIDATE] == 1);
    CI_ASSERT(verdict_counts[ZCL_CODE_SEMANTIC_VERDICT_MISMATCH] == 1);
    CI_ASSERT(verdict_counts[ZCL_CODE_SEMANTIC_VERDICT_INCOMPLETE] == 1);
}

static void ci_semantic_expect_contract(
    const struct ci_semantic_kat_row *rows, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        CI_ASSERT(rows[i].proof_needed != NULL &&
                  rows[i].proof_needed[0] != '\0');
        CI_ASSERT(rows[i].action_count == 0);
        CI_ASSERT(rows[i].merge_authorizations == 0);
        CI_ASSERT(rows[i].delete_authorizations == 0);
    }
}

static void ci_semantic_known_answers(
    const struct ci_inventory_report *report)
{
    static const char *const files[] = {
        "platform/modules/demo/include/test/code_inventory_semantic_fixture.h",
        "platform/modules/demo/src/code_inventory_semantic_fixture.c",
    };
    struct fp_candidate candidates[16];
    size_t tally[FP_V_COUNT];
    struct fp_index *fingerprint_index = fp_index_build(
        CI_FIX, files, sizeof(files) / sizeof(files[0]));
    long candidate_count = -1;
    memset(candidates, 0, sizeof(candidates));
    memset(tally, 0, sizeof(tally));
    CI_ASSERT(fingerprint_index != NULL);
    if (fingerprint_index)
        candidate_count = fp_index_select(
            fingerprint_index, candidates,
            sizeof(candidates) / sizeof(candidates[0]), tally);
    CI_ASSERT(candidate_count >= 0);
    struct ci_semantic_kat_picks picks = ci_semantic_pick(
        candidates, candidate_count, tally);

    struct codeindex *code_index = codeindex_open_source_view(CI_FIX);
    struct ci_semantic_kat_graph loop_graph, formula_graph, changed_graph;
    struct ci_semantic_kat_graph indirect_graph;
    memset(&loop_graph, 0, sizeof(loop_graph));
    memset(&formula_graph, 0, sizeof(formula_graph));
    memset(&changed_graph, 0, sizeof(changed_graph));
    memset(&indirect_graph, 0, sizeof(indirect_graph));
    ci_semantic_load_graphs(code_index, &loop_graph, &formula_graph,
                            &changed_graph, &indirect_graph);

    struct ci_semantic_kat_runtime loop_a = {0}, formula_a = {0};
    struct ci_semantic_kat_runtime changed_a = {0};
    struct ci_semantic_kat_runtime loop_b = {0}, formula_b = {0};
    struct ci_semantic_kat_runtime changed_b = {0};
    ci_semantic_fingerprint_pair(ci_semantic_loop, picks.loop,
                                 &loop_a, &loop_b);
    ci_semantic_fingerprint_pair(ci_semantic_formula, picks.formula,
                                 &formula_a, &formula_b);
    ci_semantic_fingerprint_pair(ci_semantic_changed, picks.changed,
                                 &changed_a, &changed_b);

    bool model_hint_valid = ci_semantic_model_hint();
    CI_ASSERT(model_hint_valid);
    struct ci_semantic_kat_row rows[3] = {
        {
            .left = "ci_semantic_loop",
            .right = "ci_semantic_formula",
            .proof_needed =
                "reviewed equivalence over the full shared input domain and "
                "reviewed architecture boundaries before any source action",
        },
        {
            .left = "ci_semantic_formula",
            .right = "ci_semantic_changed",
            .proof_needed =
                "the disjoint runtime fingerprints must agree before this "
                "pair can become a duplicate candidate",
        },
        {
            .left = "ci_semantic_loop",
            .right = "ci_semantic_indirect",
            .proof_needed =
                "resolve the indirect callee and obtain selected-shape plus "
                "A and B runtime fingerprints",
        },
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        rows[i].exact = ci_duplicate_evidence(
            report, rows[i].left, rows[i].right,
            CI_INVENTORY_DUPLICATE_EXACT_BODY);
        rows[i].alpha = ci_duplicate_evidence(
            report, rows[i].left, rows[i].right,
            CI_INVENTORY_DUPLICATE_ALPHA_SHAPE);
        rows[i].vector = model_hint_valid ? CI_SEMANTIC_KAT_MODEL_HINT
                                          : CI_SEMANTIC_KAT_UNKNOWN;
    }

    rows[0].shape = ci_shape_evidence(picks.loop, picks.formula);
    rows[0].graph = ci_graph_evidence(&loop_graph, &formula_graph);
    rows[0].runtime_a = ci_runtime_pair_evidence(
        picks.loop, picks.formula, &loop_a, &formula_a);
    rows[0].runtime_b = ci_runtime_pair_evidence(
        picks.loop, picks.formula, &loop_b, &formula_b);
    rows[0].distinct_a_left = loop_a.distinct;
    rows[0].distinct_a_right = formula_a.distinct;
    rows[0].distinct_b_left = loop_b.distinct;
    rows[0].distinct_b_right = formula_b.distinct;

    rows[1].shape = ci_shape_evidence(picks.formula, picks.changed);
    rows[1].graph = ci_graph_evidence(&formula_graph, &changed_graph);
    rows[1].runtime_a = ci_runtime_pair_evidence(
        picks.formula, picks.changed, &formula_a, &changed_a);
    rows[1].runtime_b = ci_runtime_pair_evidence(
        picks.formula, picks.changed, &formula_b, &changed_b);
    rows[1].distinct_a_left = formula_a.distinct;
    rows[1].distinct_a_right = changed_a.distinct;
    rows[1].distinct_b_left = formula_b.distinct;
    rows[1].distinct_b_right = changed_b.distinct;

    rows[2].shape = ci_shape_evidence(picks.loop, picks.indirect);
    rows[2].graph = ci_graph_evidence(&loop_graph, &indirect_graph);
    rows[2].runtime_a = CI_SEMANTIC_KAT_UNKNOWN;
    rows[2].runtime_b = CI_SEMANTIC_KAT_UNKNOWN;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
        rows[i].candidate = ci_candidate_verdict(&rows[i]);

    struct ci_semantic_kat_row graph_mismatch = {
        .shape = CI_SEMANTIC_KAT_MATCH,
        .graph = CI_SEMANTIC_KAT_MISMATCH,
        .runtime_a = CI_SEMANTIC_KAT_MATCH,
        .runtime_b = CI_SEMANTIC_KAT_MATCH,
        .distinct_a_left = ZCL_CODE_SEMANTIC_MIN_DISTINCT,
        .distinct_a_right = ZCL_CODE_SEMANTIC_MIN_DISTINCT,
        .distinct_b_left = ZCL_CODE_SEMANTIC_MIN_DISTINCT,
        .distinct_b_right = ZCL_CODE_SEMANTIC_MIN_DISTINCT,
    };
    CI_ASSERT(ci_candidate_verdict(&graph_mismatch) ==
              ZCL_CODE_SEMANTIC_VERDICT_MISMATCH);

    ci_semantic_expect_loop_formula(&rows[0]);
    ci_semantic_expect_formula_changed(&rows[1]);
    ci_semantic_expect_indirect(&rows[2], &indirect_graph);
    ci_semantic_expect_mutations(rows);
    ci_semantic_expect_verdict_counts(rows, sizeof(rows) / sizeof(rows[0]));
    ci_semantic_expect_contract(rows, sizeof(rows) / sizeof(rows[0]));
    codeindex_close(code_index);
    fp_index_free(fingerprint_index);
}

/* Render the artifact for `report` into a heap string; NULL on failure. */
static char *ci_render(const struct ci_inventory_report *report)
{
    FILE *tmp = tmpfile();
    if (!tmp) return NULL;
    char *buf = NULL;
    bool ok = codeindex_inventory_render(tmp, report) && fflush(tmp) == 0 &&
              fseek(tmp, 0, SEEK_END) == 0;
    long size = ok ? ftell(tmp) : -1;
    if (size >= 0 && fseek(tmp, 0, SEEK_SET) == 0) {
        buf = malloc((size_t)size + 1);
        if (buf && fread(buf, 1, (size_t)size, tmp) == (size_t)size)
            buf[size] = '\0';
        else {
            free(buf);
            buf = NULL;
        }
    }
    fclose(tmp);
    return buf;
}

/* Re-analyze CI_FIX and render it; NULL on failure. */
static char *ci_render_fixture(void)
{
    struct ci_inventory_report *report = codeindex_inventory_analyze(CI_FIX);
    if (!report) return NULL;
    char *text = ci_render(report);
    codeindex_inventory_free(report);
    return text;
}

#define CI_EDIT_CAP 16384

/* Read all of `path` into buf (NUL-terminated); false when the file does not
 * fit or a read errors, so an edit can never act on a truncated file. */
static bool ci_slurp(const char *path, char buf[CI_EDIT_CAP])
{
    FILE *in = fopen(path, "rb");
    if (!in) return false;
    size_t n = fread(buf, 1, CI_EDIT_CAP - 1, in);
    bool whole = !ferror(in) && fgetc(in) == EOF && !ferror(in);
    fclose(in);
    buf[n] = '\0';
    return whole;
}

/* Insert `text` after the first line of `path`, or append it at EOF when
 * `append` is set. */
static bool ci_edit(const char *path, const char *text, bool append)
{
    static char buf[CI_EDIT_CAP];
    if (!ci_slurp(path, buf)) return false;
    char *at = append ? buf + strlen(buf) : strchr(buf, '\n');
    if (!at) return false;
    if (!append) at++;
    FILE *out = fopen(path, "wb");
    if (!out) return false;
    size_t head = (size_t)(at - buf);
    bool ok = fwrite(buf, 1, head, out) == head &&
              fputs(text, out) >= 0 && fputs(at, out) >= 0;
    return fclose(out) == 0 && ok;
}

/* True when two lines of `text` are byte-identical. */
static bool ci_has_duplicate_line(const char *text)
{
    for (const char *a = text; *a; a = strchr(a, '\n') + 1) {
        size_t alen = (size_t)(strchr(a, '\n') - a) + 1;
        for (const char *b = a + alen; *b; ) {
            size_t blen = (size_t)(strchr(b, '\n') - b) + 1;
            if (alen == blen && memcmp(a, b, alen) == 0) return true;
            b += blen;
        }
    }
    return false;
}

/* Copy of the `nth` line holding both needles, or NULL. */
static char *ci_row(const char *text, const char *n1, const char *n2, int nth)
{
    for (const char *p = text; *p; p = strchr(p, '\n') + 1) {
        size_t len = (size_t)(strchr(p, '\n') - p);
        char *row = malloc(len + 1);
        if (!row) return NULL;
        memcpy(row, p, len);
        row[len] = '\0';
        if (strstr(row, n1) && strstr(row, n2) && nth-- == 0) return row;
        free(row);
    }
    return NULL;
}

/* demo_platform is defined twice in demo.c under #if/#else: its two arm rows
 * must differ, carry arm 1 and arm 2, and no two rendered lines may match. */
static void ci_arm_rows(const char *text)
{
    const char *rec = "\"record\":\"definition_arm\"";
    const char *sym = "\"symbol\":\"demo_platform\"";
    char *one = ci_row(text, rec, sym, 0);
    char *two = ci_row(text, rec, sym, 1);
    CI_ASSERT(one && two && strcmp(one, two) != 0);
    CI_ASSERT(one && strstr(one, "\"arm\":1") != NULL);
    CI_ASSERT(two && strstr(two, "\"arm\":2") != NULL);
    CI_ASSERT(strstr(text, "\"line\":") == NULL);
    CI_ASSERT(!ci_has_duplicate_line(text));
    free(one);
    free(two);
}

/* The rendered artifact must not move when a pure line shift happens above a
 * definition and its declaration, and must change when a symbol is added.
 * Every file edited here is restored so later assertions see the original. */
static void ci_render_shift_invariance(void)
{
    const char *src = CI_FIX "/platform/modules/demo/src/demo.c";
    const char *hdr = CI_FIX "/platform/modules/demo/include/demo/demo.h";
    static char src_orig[CI_EDIT_CAP], hdr_orig[CI_EDIT_CAP];
    CI_ASSERT(ci_slurp(src, src_orig) && ci_slurp(hdr, hdr_orig));
    char *before = ci_render_fixture();
    CI_ASSERT(before != NULL);
    if (before) ci_arm_rows(before);
    CI_ASSERT(ci_edit(src, "/* shifted: above the first definition */\n",
                      false));
    CI_ASSERT(ci_edit(hdr, "/* shifted: above the declarations */\n", false));
    char *shifted = ci_render_fixture();
    CI_ASSERT(shifted != NULL);
    CI_ASSERT(before && shifted && strcmp(before, shifted) == 0);
    CI_ASSERT(ci_edit(hdr, "int demo_extra(int value);\n", true));
    CI_ASSERT(ci_edit(src, "int demo_extra(int value) { return value * 3; }\n",
                      true));
    char *grown = ci_render_fixture();
    CI_ASSERT(grown != NULL);
    CI_ASSERT(shifted && grown && strcmp(shifted, grown) != 0);
    CI_ASSERT(ci_write(src, src_orig) && ci_write(hdr, hdr_orig));
    char *restored = ci_render_fixture();
    CI_ASSERT(restored && before && strcmp(restored, before) == 0);
    free(before);
    free(shifted);
    free(grown);
    free(restored);
}

static void ci_test_room_uses(const struct ci_inventory_report *report,
                             const struct ci_inventory_capability *cap)
{
    const struct ci_inventory_symbol *stub = ci_symbol(report, cap, "demo_stub");
    CI_ASSERT(stub != NULL);
    if (!stub) return;
    CI_ASSERT(stub->production_use_files == 3);
    CI_ASSERT(stub->test_use_files == 2);
    CI_ASSERT(stub->test_evidence == CI_INVENTORY_TEST_SOURCE_ONLY);
    CI_ASSERT(stub->registered_test_group[0] == '\0');
}

static void ci_include_work_once(void)
{
    struct ci_inventory_include_work work = codeindex_inventory_test_include_work();
    printf("  inventory include work: sites=%llu resolver_calls=%llu\n",
           (unsigned long long)work.include_sites,
           (unsigned long long)work.resolver_calls);
    CI_ASSERT(work.include_sites > 0);
    CI_ASSERT(work.resolver_calls == work.include_sites);
}

static bool ci_include_fixture(void)
{
    if (system("rm -rf " CI_INCLUDE_FIX " && mkdir -p "
        CI_INCLUDE_FIX "/platform/modules/demo/include/a "
        CI_INCLUDE_FIX "/platform/modules/demo/include/b "
        CI_INCLUDE_FIX "/platform/modules/demo/include/demo "
        CI_INCLUDE_FIX "/platform/modules/demo/src "
        CI_INCLUDE_FIX "/tests/harness/src "
        CI_INCLUDE_FIX "/tools/dev " CI_INCLUDE_FIX "/tools/lint") != 0)
        return false;
    return ci_write(CI_INCLUDE_A, "int include_probe_a(void);\n") &&
        ci_write(CI_INCLUDE_B, CI_INCLUDE_B_TEXT) &&
        ci_write(CI_INCLUDE_U, "int include_unique(void);\n") &&
        ci_write(CI_INCLUDE_FIX "/platform/modules/demo/include/a/relative.c",
            "#include \"shared.h\"\n#include \"shared.h\"\n"
            "int include_probe_a(void) { return 1; }\n") &&
        ci_write(CI_INCLUDE_FIX "/platform/modules/demo/include/b/relative.c",
            "#include \"shared.h\"\n"
            "int include_probe_b(void) { return 2; }\n") &&
        ci_write(CI_INCLUDE_FIX "/platform/modules/demo/src/ambiguous.c",
            "#include \"shared.h\"\n#include \"shared.h\"\n"
            "#include \"missing_inventory.h\"\n#include \"missing_inventory.h\"\n"
            "int include_ambiguous(void) { return 3; }\n") &&
        ci_write(CI_INCLUDE_FIX "/platform/modules/demo/src/unique.c",
            "#include \"unique.h\"\n#include \"unique.h\"\n"
            "int include_unique(void) { return 4; }\n") &&
        ci_write(CI_INCLUDE_FIX "/platform/modules/demo/src/exact.c",
            "#include \"a/shared.h\"\n#include \"a/shared.h\"\n"
            "int include_exact(void) { return include_probe_a(); }\n") &&
        ci_write(CI_INCLUDE_FIX "/tests/harness/src/test_include_reuse.c",
            "#include \"a/shared.h\"\n#include \"a/shared.h\"\n"
            "#include \"shared.h\"\n#include \"missing_inventory.h\"\n"
            "int test_include_reuse(void) { return include_probe_a(); }\n") &&
        ci_write(CI_INCLUDE_FIX "/tools/dev/test_group_catalog.def",
            "ZCL_TEST_GROUP(include_reuse)\n") &&
        ci_write(CI_INCLUDE_FIX "/tools/lint/arm_symbol_single_baseline.txt",
            "# z23-generated-artifact: zcl.generated_artifact.v1\n"
            "# artifact-id: zcl.arm_symbol_single_baseline.v1\n"
            "# asserts: multi_arm_definition(path,symbol)\n"
            "# generated-by: build/bin/z23-lint check-arm-symbol-single\n"
            "# regenerate: ZCL_LINT_MODE=UPDATE build/bin/z23-lint check-arm-symbol-single\n");
}

static void ci_include_semantics(const struct ci_inventory_report *report,
                                  bool ambiguous)
{
    CI_ASSERT(report != NULL);
    if (!report)
        return;
    const struct ci_inventory_capability *a = ci_cap(report,
        "platform/modules/demo/include/a/shared.h");
    const struct ci_inventory_capability *b = ci_cap(report,
        "platform/modules/demo/include/b/shared.h");
    const struct ci_inventory_capability *u = ci_cap(report,
        "platform/modules/demo/include/demo/unique.h");
    CI_ASSERT(a != NULL);
    CI_ASSERT(u != NULL);
    if (!a || !u)
        return;
    CI_ASSERT(a->production_use_files == (ambiguous ? 2 : 4));
    CI_ASSERT(a->test_use_files == 1);
    CI_ASSERT(a->registered_test_symbols == 1);
    CI_ASSERT(u->production_use_files == 1);
    CI_ASSERT(report->unresolved_include_sites == (ambiguous ? 6 : 3));
    if (ambiguous) {
        CI_ASSERT(b != NULL);
        CI_ASSERT(b && b->production_use_files == 1);
    } else {
        CI_ASSERT(b == NULL);
    }
}

static void ci_exact_include_collision(void)
{
    const char *path = CI_INCLUDE_FIX
        "/platform/modules/duplicate/include/a/shared.h";
    CI_ASSERT(system("mkdir -p " CI_INCLUDE_FIX
        "/platform/modules/duplicate/include/a "
        CI_INCLUDE_FIX "/platform/modules/duplicate/src") == 0);
    CI_ASSERT(ci_write(path, "int include_probe_a(void);\n"));
    CI_ASSERT(ci_write(CI_INCLUDE_FIX
        "/platform/modules/duplicate/src/duplicate.c",
        "int include_probe_a(void) { return 5; }\n"));
    struct ci_inventory_report *report = codeindex_inventory_analyze(CI_INCLUDE_FIX);
    CI_ASSERT(report != NULL);
    if (!report) return;
    const struct ci_inventory_capability *a = ci_cap(report,
        "platform/modules/demo/include/a/shared.h");
    const struct ci_inventory_capability *duplicate = ci_cap(report,
        "platform/modules/duplicate/include/a/shared.h");
    CI_ASSERT(a && a->production_use_files == 1);
    CI_ASSERT(a && a->test_use_files == 0);
    CI_ASSERT(a && a->registered_test_symbols == 0);
    CI_ASSERT(duplicate && duplicate->production_use_files == 0);
    CI_ASSERT(report->unresolved_include_sites == 10);
    codeindex_inventory_free(report);
}

static void ci_include_resolution_lifetime(void)
{
    CI_ASSERT(ci_include_fixture());
    struct ci_inventory_report *first = codeindex_inventory_analyze(CI_INCLUDE_FIX);
    ci_include_work_once();
    ci_include_semantics(first, true);
    char *before = first ? ci_render(first) : NULL;
    CI_ASSERT(before != NULL);
    codeindex_inventory_free(first);

    struct ci_inventory_report *invalid = codeindex_inventory_analyze("");
    CI_ASSERT(invalid == NULL);
    codeindex_inventory_free(invalid);
    struct ci_inventory_include_work work = codeindex_inventory_test_include_work();
    CI_ASSERT(work.include_sites == 0);
    CI_ASSERT(work.resolver_calls == 0);

    CI_ASSERT(remove(CI_INCLUDE_B) == 0);
    struct ci_inventory_report *changed = codeindex_inventory_analyze(CI_INCLUDE_FIX);
    ci_include_work_once();
    ci_include_semantics(changed, false);
    codeindex_inventory_free(changed);
    CI_ASSERT(ci_write(CI_INCLUDE_B, CI_INCLUDE_B_TEXT));
    struct ci_inventory_report *restored = codeindex_inventory_analyze(CI_INCLUDE_FIX);
    ci_include_work_once();
    ci_include_semantics(restored, true);
    char *after = restored ? ci_render(restored) : NULL;
    CI_ASSERT(after != NULL);
    CI_ASSERT(before && after && strcmp(before, after) == 0);
    free(before);
    free(after);
    codeindex_inventory_free(restored);
    ci_exact_include_collision();
    if (!ci_failures)
        TEST_DISCARD(system("rm -rf " CI_INCLUDE_FIX));
}

static void ci_registered_root_checks(const struct ci_inventory_report *first)
{
    CI_ASSERT(first->registered_test_groups == 2);
    CI_ASSERT(first->registered_test_roots_found == 1);
    CI_ASSERT(first->registered_test_roots_missing == 1);
    CI_ASSERT(first->ambiguous_registered_test_roots == 0);
    CI_ASSERT(first->test_root_gap_count == 1);
    CI_ASSERT(first->test_root_gap_count == 1 &&
              strcmp(first->test_root_gaps[0].group,
                     "generated_fixture") == 0);
}

static void ci_capability_checks(
    const struct ci_inventory_capability *demo,
    const struct ci_inventory_capability *package,
    const struct ci_inventory_capability *other)
{
    CI_ASSERT(demo != NULL);
    CI_ASSERT(package != NULL);
    CI_ASSERT(other != NULL);
    CI_ASSERT(demo && strcmp(demo->include_token, "demo/demo.h") == 0);
    CI_ASSERT(demo && demo->production_use_files >= 1);
    CI_ASSERT(demo && demo->test_use_files >= 1);
    CI_ASSERT(demo && demo->purpose_unproven);
}

static void ci_symbol_checks(const struct ci_inventory_symbol *validate,
                             const struct ci_inventory_symbol *stub,
                             const struct ci_inventory_symbol *platform)
{
    CI_ASSERT(validate != NULL);
    CI_ASSERT(validate && validate->test_evidence ==
              CI_INVENTORY_TEST_REGISTERED_REACHABLE);
    CI_ASSERT(validate && strcmp(validate->registered_test_group,
                                 "code_inventory_fixture") == 0);
    CI_ASSERT(stub != NULL);
    if (stub && !stub->constant_return_body)
        fprintf(stderr, "  code_inventory: stub definition=%s:%d\n",
                stub->definition_path, stub->definition_line);
    CI_ASSERT(stub && stub->constant_return_body);
    CI_ASSERT(stub && strcmp(stub->constant_return_value, "true") == 0);
    CI_ASSERT(platform && platform->multi_arm_definition);
    CI_ASSERT(platform && platform->definition_arm_count == 2);
    CI_ASSERT(platform && !platform->constant_return_body);
    CI_ASSERT(platform && strcmp(platform->definition_evidence,
              "multiple_preprocessor_arms_UNPROVEN") == 0);
}

/* A function whose return type is a tag (`enum demo_mode demo_mode_of(`) has
 * a body the registered root reaches; the body walker must not drop it. */
static void ci_tagged_return_checks(
    const struct ci_inventory_report *first,
    const struct ci_inventory_capability *demo)
{
    const struct ci_inventory_symbol *mode = ci_symbol(
        first, demo, "demo_mode_of");
    CI_ASSERT(mode != NULL);
    CI_ASSERT(mode && mode->test_evidence ==
              CI_INVENTORY_TEST_REGISTERED_REACHABLE);
    CI_ASSERT(mode && strcmp(mode->registered_test_group,
                             "code_inventory_fixture") == 0);
}

static void ci_local_symbol_checks(
    const struct ci_inventory_report *first,
    const struct ci_inventory_symbol *demo_local,
    const struct ci_inventory_symbol *other_local)
{
    CI_ASSERT(demo_local != NULL);
    CI_ASSERT(other_local != NULL);
    CI_ASSERT(demo_local && strcmp(demo_local->definition_path,
              "platform/modules/demo/include/demo/demo.h") == 0);
    CI_ASSERT(other_local && strcmp(other_local->definition_path,
              "platform/modules/demo/include/demo/other.h") == 0);
    CI_ASSERT(demo_local && strcmp(demo_local->definition_evidence,
              "declaration_is_definition") == 0);
    CI_ASSERT(demo_local && demo_local->production_use_files == 1);
    CI_ASSERT(other_local && other_local->production_use_files == 1);
    CI_ASSERT(demo_local && demo_local->test_evidence ==
              CI_INVENTORY_TEST_REGISTERED_REACHABLE);
    CI_ASSERT(other_local && other_local->test_evidence !=
              CI_INVENTORY_TEST_REGISTERED_REACHABLE);
    CI_ASSERT(first->unresolved_include_sites == 3);
}

static void ci_duplicate_scan(const struct ci_inventory_report *first,
                              bool *exact, bool *shape)
{
    for (int i = 0; i < first->duplicate_count; i++) {
        const struct ci_inventory_duplicate *d = &first->duplicates[i];
        if (d->kind == CI_INVENTORY_DUPLICATE_EXACT_BODY &&
            ci_pair_names(d->symbol_a, d->symbol_b,
                          "demo_validate", "demo_validate_copy"))
            *exact = true;
        if (d->kind == CI_INVENTORY_DUPLICATE_ALPHA_SHAPE &&
            ci_pair_names(d->symbol_a, d->symbol_b,
                          "alpha_one", "alpha_two")) {
            *shape = true;
            CI_ASSERT(d->proof_needed[0] != '\0');
        }
    }
}

static void ci_invariant_scan(const struct ci_inventory_report *first,
                              bool *stub_gap, bool *platform_gap)
{
    for (int i = 0; i < first->invariant_count; i++) {
        const struct ci_inventory_invariant *inv = &first->invariants[i];
        if (strcmp(inv->symbol, "demo_stub") == 0 &&
            strcmp(inv->verdict, "UNPROVEN") == 0)
            *stub_gap = true;
        else if (strcmp(inv->symbol, "demo_platform") == 0 &&
                 inv->constant_return_body &&
                 strcmp(inv->constant_return_value, "true") == 0 &&
                 inv->multi_arm_definition &&
                 strcmp(inv->definition_scope,
                        "preprocessor_arm_UNPROVEN") == 0)
            *platform_gap = true;
    }
}

static void ci_definition_arm_scan(const struct ci_inventory_report *first,
                                   bool *constant_arm, bool *real_arm)
{
    for (int i = 0; i < first->definition_arm_count; i++) {
        const struct ci_inventory_definition_arm *arm =
            &first->definition_arms[i];
        if (strcmp(arm->symbol, "demo_platform") != 0) continue;
        if (arm->constant_return_body &&
            strcmp(arm->constant_return_value, "true") == 0 &&
            strcmp(arm->preprocessor_guard, "defined(_WIN32)") == 0)
            *constant_arm = true;
        if (!arm->constant_return_body &&
            strcmp(arm->preprocessor_guard,
                   "else:defined(_WIN32)") == 0)
            *real_arm = true;
    }
}

#define CI_TAG_FIX "test-tmp/code-inventory-tagged-fixture"

/* Two identical tag-led functions, plus a typedef and a tag definition that
 * carry the same kind of body but must stay rejected. */
static bool ci_tagged_fixture(void)
{
    if (system("rm -rf " CI_TAG_FIX " && mkdir -p "
               CI_TAG_FIX "/platform/modules/demo/include/demo "
               CI_TAG_FIX "/platform/modules/demo/src "
               CI_TAG_FIX "/tests/harness/src "
               CI_TAG_FIX "/tools/dev "
               CI_TAG_FIX "/tools/lint") != 0) return false;
    return ci_write(CI_TAG_FIX "/platform/modules/demo/include/demo/tagged.h",
        "/* purpose: Expose tag-led functions for the fixture. */\n"
        "#ifndef TAGGED_H\n#define TAGGED_H\n"
        "enum tagged_mode { TAGGED_OFF, TAGGED_ON };\n"
        "enum tagged_mode tagged_check_a(int value);\n"
        "enum tagged_mode tagged_check_b(int value);\n#endif\n") &&
        ci_write(CI_TAG_FIX "/platform/modules/demo/src/tagged.c",
        "#include \"demo/tagged.h\"\n"
        "enum tagged_mode tagged_check_a(int value)\n{\n"
        "    if (value <= 0) return TAGGED_OFF;\n"
        "    if (value > 1000) return TAGGED_OFF;\n"
        "    if ((value % 2) == 0) return TAGGED_ON;\n"
        "    return TAGGED_OFF;\n}\n"
        "enum tagged_mode tagged_check_b(int value)\n{\n"
        "    if (value <= 0) return TAGGED_OFF;\n"
        "    if (value > 1000) return TAGGED_OFF;\n"
        "    if ((value % 2) == 0) return TAGGED_ON;\n"
        "    return TAGGED_OFF;\n}\n"
        "typedef struct __attribute__((x)) {\n"
        "    int lead;\n    int first;\n    int second;\n    int third;\n"
        "    int fourth;\n    int fifth;\n    int sixth;\n"
        "} tagged_pair_t;\n"
        "struct __attribute__((x)) tagged_box {\n"
        "    int lead;\n    int first;\n    int second;\n    int third;\n"
        "    int fourth;\n    int fifth;\n    int sixth;\n"
        "};\n") &&
        ci_write(CI_TAG_FIX "/tests/harness/src/test_tagged.c",
        "#include \"demo/tagged.h\"\n"
        "int test_tagged_fixture(void)\n{\n"
        "    return tagged_check_a(2) == TAGGED_ON &&\n"
        "        tagged_check_b(3) == TAGGED_OFF ? 0 : 1;\n}\n") &&
        ci_write(CI_TAG_FIX "/tools/dev/test_group_catalog.def",
        "/* Include with ZCL_TEST_GROUP(name) and ZCL_SPEC_GROUP(name). */\n"
        "ZCL_TEST_GROUP(tagged_fixture)\n") &&
        ci_write(CI_TAG_FIX "/tools/lint/arm_symbol_single_baseline.txt",
        "# z23-generated-artifact: zcl.generated_artifact.v1\n"
        "# artifact-id: zcl.arm_symbol_single_baseline.v1\n"
        "# asserts: multi_arm_definition(path,symbol)\n"
        "# generated-by: build/bin/z23-lint check-arm-symbol-single\n"
        "# regenerate: ZCL_LINT_MODE=UPDATE build/bin/z23-lint check-arm-symbol-single\n");
}

/* A tag-led function is reachable from its registered root. The duplicate pass
 * skips tag-led bodies, so the identical pair adds no record; the count of
 * skipped bodies is exactly the two functions, so the typedef and the tag
 * definition were rejected and never became bodies. */
static void ci_tag_led_checks(void)
{
    struct ci_inventory_report *report = codeindex_inventory_analyze(CI_TAG_FIX);
    CI_ASSERT(report != NULL);
    if (!report) return;
    CI_ASSERT(report->registered_test_roots_found == 1);
    const struct ci_inventory_capability *cap = ci_cap(
        report, "platform/modules/demo/include/demo/tagged.h");
    const struct ci_inventory_symbol *a = ci_symbol(report, cap, "tagged_check_a");
    CI_ASSERT(a != NULL);
    CI_ASSERT(a && a->test_evidence == CI_INVENTORY_TEST_REGISTERED_REACHABLE);
    CI_ASSERT(report->duplicate_tag_led_excluded == 2);
    CI_ASSERT(report->duplicate_count == 0);
    for (int i = 0; i < report->duplicate_count; i++) {
        const struct ci_inventory_duplicate *d = &report->duplicates[i];
        CI_ASSERT(!ci_pair_names(d->symbol_a, d->symbol_b,
                                 "tagged_check_a", "tagged_check_b"));
    }
    codeindex_inventory_free(report);
    if (!ci_failures) TEST_DISCARD(system("rm -rf " CI_TAG_FIX));
}

#define CI_ARM_FIX "test-tmp/code-inventory-arm-index-fixture"

/* Same symbol, adjacent definitions and a same-named definition in another
 * file: each arm must bind the body in its own file and line interval. */
static bool ci_arm_index_fixture(void)
{
    if (system("rm -rf " CI_ARM_FIX " && mkdir -p "
               CI_ARM_FIX "/platform/modules/demo/include/demo "
               CI_ARM_FIX "/platform/modules/demo/src "
               CI_ARM_FIX "/tests/harness/src "
               CI_ARM_FIX "/tools/dev " CI_ARM_FIX "/tools/lint") != 0) return false;
    return ci_write(CI_ARM_FIX "/platform/modules/demo/include/demo/arms.h",
        "/* purpose: Expose adjacent alternate definitions. */\n"
        "int arm_index_pick(int value);\n") &&
        ci_write(CI_ARM_FIX "/platform/modules/demo/src/arms.c",
        "#include \"demo/arms.h\"\n"
        "#if defined(ARM_FIRST)\n"
        "int arm_index_pick(int value) { (void)value; return 0; }\n"
        "#elif defined(ARM_SECOND)\n"
        "int arm_index_pick(int value) { (void)value; return 1; }\n"
        "#else\n"
        "int arm_index_pick(int value) { return value + 2; }\n"
        "#endif\n") &&
        ci_write(CI_ARM_FIX "/platform/modules/demo/src/other_arms.c",
        "#include \"demo/arms.h\"\n"
        "int arm_index_pick(int value) { (void)value; return 1; }\n") &&
        ci_write(CI_ARM_FIX "/tests/harness/src/test_arm_index_fixture.c",
        "#include \"demo/arms.h\"\n"
        "int test_arm_index_fixture(void) { return arm_index_pick(0); }\n") &&
        ci_write(CI_ARM_FIX "/tools/dev/test_group_catalog.def",
        "ZCL_TEST_GROUP(arm_index_fixture)\n") &&
        ci_write(CI_ARM_FIX "/tools/lint/arm_symbol_single_baseline.txt",
        "# z23-generated-artifact: zcl.generated_artifact.v1\n"
        "# artifact-id: zcl.arm_symbol_single_baseline.v1\n"
        "# asserts: multi_arm_definition(path,symbol)\n"
        "# generated-by: build/bin/z23-lint check-arm-symbol-single\n"
        "# regenerate: ZCL_LINT_MODE=UPDATE build/bin/z23-lint check-arm-symbol-single\n"
        "platform/modules/demo/src/arms.c\tarm_index_pick\n"
        "platform/modules/demo/src/other_arms.c\tarm_index_pick\n");
}
static int ci_arm_index_match(const struct ci_inventory_definition_arm *arm)
{
    bool main = !strcmp(arm->definition_path, "platform/modules/demo/src/arms.c");
    if (!main) return !strcmp(arm->definition_path, "platform/modules/demo/src/other_arms.c") &&
        arm->definition_line == 2 && arm->constant_return_body &&
        !strcmp(arm->constant_return_value, "1") ? 8 : 0;
    if (arm->definition_line == 3 && arm->constant_return_body &&
        !strcmp(arm->constant_return_value, "0")) return 1;
    if (arm->definition_line == 5 && arm->constant_return_body &&
        !strcmp(arm->constant_return_value, "1")) return 2;
    if (arm->definition_line == 7 && !arm->constant_return_body &&
        !strcmp(arm->constant_return_evidence, "parsed_definition_body")) return 4;
    return 0;
}
static void ci_arm_index_checks(void)
{
    struct ci_inventory_report *report = codeindex_inventory_analyze(CI_ARM_FIX);
    CI_ASSERT(report != NULL);
    if (!report) return;
    CI_ASSERT(report->definition_arm_count == 4);
    int seen = 0;
    for (int i = 0; i < report->definition_arm_count; ++i) {
        const struct ci_inventory_definition_arm *arm = &report->definition_arms[i];
        if (strcmp(arm->symbol, "arm_index_pick")) continue;
        seen |= ci_arm_index_match(arm);
    }
    CI_ASSERT(seen == 15);
    codeindex_inventory_free(report);
    if (!ci_failures) TEST_DISCARD(system("rm -rf " CI_ARM_FIX));
}

#define CI_PAR_FIX "test-tmp/code-inventory-parallel-fixture"
enum { CI_PAR_UNITS = 140 };

static bool ci_parallel_fixture_write_unit(int i)
{
    char hpath[256], cpath[256], hbody[256], cbody[2048];
    int hn = snprintf(hpath, sizeof(hpath),
                      CI_PAR_FIX "/platform/modules/par/include/par/u%03d.h", i);
    int cn = snprintf(cpath, sizeof(cpath),
                      CI_PAR_FIX "/platform/modules/par/src/u%03d.c", i);
    int hbn = snprintf(hbody, sizeof(hbody),
                       "/* purpose: unit %03d */\nint par_fn_%03d(int x);\n", i, i);
    int cbn = snprintf(cbody, sizeof(cbody),
                       "#include \"par/u%03d.h\"\n"
                       "#include \"u%03d.h\"\n"
                       "static int par_local(int x) { return x + %d; }\n"
                       "int par_fn_%03d(int x) {\n"
                       "    int s = par_local(x) + par_local(x) + par_local(x) + par_local(x);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    s += par_local(s) + par_local(s) + par_local(s) + par_local(s);\n"
                       "    return s;\n}\n",
                       i, (i + 1) % CI_PAR_UNITS, i, i);
    return hn > 0 && (size_t)hn < sizeof(hpath) &&
           cn > 0 && (size_t)cn < sizeof(cpath) &&
           hbn > 0 && (size_t)hbn < sizeof(hbody) &&
           cbn > 0 && (size_t)cbn < sizeof(cbody) &&
           ci_write(hpath, hbody) && ci_write(cpath, cbody);
}

static bool ci_parallel_fixture(void)
{
    if (system("rm -rf " CI_PAR_FIX " && mkdir -p "
        CI_PAR_FIX "/platform/modules/par/include/par "
        CI_PAR_FIX "/platform/modules/par/src "
        CI_PAR_FIX "/tests/harness/src "
        CI_PAR_FIX "/tools/dev " CI_PAR_FIX "/tools/lint") != 0)
        return false;
    for (int i = 0; i < CI_PAR_UNITS; i++)
        if (!ci_parallel_fixture_write_unit(i)) return false;
    return ci_write(CI_PAR_FIX "/tests/harness/src/test_par_root.c",
        "#include \"par/u000.h\"\n"
        "int test_par_root(void) { return par_fn_000(1); }\n") &&
        ci_write(CI_PAR_FIX "/tools/dev/test_group_catalog.def",
        "ZCL_TEST_GROUP(par_root)\n") &&
        ci_write(CI_PAR_FIX "/tools/lint/arm_symbol_single_baseline.txt",
        "# z23-generated-artifact: zcl.generated_artifact.v1\n"
        "# artifact-id: zcl.arm_symbol_single_baseline.v1\n"
        "# asserts: multi_arm_definition(path,symbol)\n"
        "# generated-by: build/bin/z23-lint check-arm-symbol-single\n"
        "# regenerate: ZCL_LINT_MODE=UPDATE build/bin/z23-lint check-arm-symbol-single\n");
}

static void ci_parallel_wave_determinism(void)
{
    CI_ASSERT(ci_parallel_fixture());
    struct ci_inventory_report *a = codeindex_inventory_analyze(CI_PAR_FIX);
    ci_include_work_once();
    struct ci_inventory_report *b = codeindex_inventory_analyze(CI_PAR_FIX);
    ci_include_work_once();
    CI_ASSERT(a != NULL && b != NULL);
    if (a && b) {
        CI_ASSERT(a->capability_count == CI_PAR_UNITS);
        CI_ASSERT(a->files_scanned == CI_PAR_UNITS * 2 + 1);
        CI_ASSERT(a->registered_test_roots_found == 1);
        CI_ASSERT(memcmp(a->source_root_sha3, b->source_root_sha3, 32) == 0);
        const struct ci_inventory_capability *u0 = ci_cap(
            a, "platform/modules/par/include/par/u000.h");
        const struct ci_inventory_symbol *fn0 = ci_symbol(a, u0, "par_fn_000");
        CI_ASSERT(u0 && u0->production_use_files == 2 && u0->test_use_files == 1);
        CI_ASSERT(fn0 && fn0->test_evidence == CI_INVENTORY_TEST_REGISTERED_REACHABLE);
        char *ra = ci_render(a), *rb = ci_render(b);
        CI_ASSERT(ra && rb && strcmp(ra, rb) == 0);
        free(ra);
        free(rb);
    }
    codeindex_inventory_free(a);
    codeindex_inventory_free(b);
    if (!ci_failures) TEST_DISCARD(system("rm -rf " CI_PAR_FIX));
}

#define CI_SCOPE "test-tmp/code-inventory-scope"
#define CI_PKG CI_SCOPE "/contexts/commons/packages/"
#define CI_CATALOG CI_SCOPE "/tools/dev/test_group_catalog.def"
#define CI_HELPER(name, limit) \
    "static int " name "(int value)\n{\n" \
    "    int result = first_call(value, 7);\n" \
    "    if (result < 0) return result;\n" \
    "    result = second_call(result, value);\n" \
    "    if (result == 0) return first_call(value, 7);\n" \
    "    if (result > value) result = second_call(result, 7);\n" \
    "    return result + " limit ";\n}\n"

static bool ci_scope_fixture(void)
{
    if (system("rm -rf " CI_SCOPE " && mkdir -p "
               CI_PKG "pkg_a/include/pkg_a " CI_PKG "pkg_a/src "
               CI_PKG "pkg_a/tests " CI_PKG "pkg_b/include/pkg_b "
               CI_PKG "pkg_b/src " CI_SCOPE "/platform/modules/demo/src "
               CI_SCOPE "/engine/modules/demo/src " CI_SCOPE "/tools/dev "
               CI_SCOPE "/tools/lint") != 0) return false;
    return ci_copy(CI_FIX "/tools/lint/arm_symbol_single_baseline.txt",
                   CI_SCOPE "/tools/lint/arm_symbol_single_baseline.txt") &&
        ci_write(CI_CATALOG, "ZCL_TEST_GROUP(other_group)\n") &&
        ci_write(CI_PKG "pkg_a/include/pkg_a/a.h",
                 "/** Must return a valid value. */\nint pkg_a_value(void);\n") &&
        ci_write(CI_PKG "pkg_b/include/pkg_b/b.h",
                 "/** Must return a valid value. */\nint pkg_b_value(void);\n") &&
        ci_write(CI_PKG "pkg_a/tests/test_pkg_a.c",
                 "int main(void) { return pkg_a_value(); }\n") &&
        ci_write(CI_PKG "pkg_a/src/a.c", CI_HELPER("helper_a", "7")) &&
        ci_write(CI_PKG "pkg_b/src/b.c", CI_HELPER("helper_b", "7")) &&
        ci_write(CI_PKG "pkg_b/src/c.c", CI_HELPER("helper_c", "7")) &&
        ci_write(CI_PKG "pkg_b/src/d.c", CI_HELPER("helper_d", "8")) &&
        ci_write(CI_SCOPE "/engine/modules/demo/src/e.c", CI_HELPER("helper_e", "7")) &&
        ci_write(CI_SCOPE "/platform/modules/demo/src/f.c", CI_HELPER("helper_f", "7"));
}

static void ci_scope_checks(void)
{
    CI_ASSERT(ci_scope_fixture());
    struct ci_inventory_report *report = codeindex_inventory_analyze(CI_SCOPE);
    CI_ASSERT(report && report->invariant_count == 2);
    codeindex_inventory_free(report);
    CI_ASSERT(ci_write(CI_CATALOG, "ZCL_TEST_GROUP(commons_package_tests)\n"));
    report = codeindex_inventory_analyze(CI_SCOPE);
    CI_ASSERT(report != NULL);
    if (!report) return;
    CI_ASSERT(report->duplicate_count == 3);
    CI_ASSERT(ci_duplicate_evidence(report, "helper_b", "helper_c",
              CI_INVENTORY_DUPLICATE_EXACT_BODY) == CI_SEMANTIC_KAT_MATCH);
    CI_ASSERT(ci_duplicate_evidence(report, "helper_e", "helper_f",
              CI_INVENTORY_DUPLICATE_EXACT_BODY) == CI_SEMANTIC_KAT_MATCH);
    CI_ASSERT(ci_duplicate_evidence(report, "helper_b", "helper_d",
              CI_INVENTORY_DUPLICATE_ALPHA_SHAPE) == CI_SEMANTIC_KAT_MATCH);
    const struct ci_inventory_capability *cap = ci_cap(report,
        "contexts/commons/packages/pkg_a/include/pkg_a/a.h");
    const struct ci_inventory_symbol *a = ci_symbol(report, cap, "pkg_a_value");
    CI_ASSERT(a && a->test_evidence == CI_INVENTORY_TEST_REGISTERED_REACHABLE);
    CI_ASSERT(a && strcmp(a->registered_test_group, "commons_package_tests") == 0);
    CI_ASSERT(report->invariant_count == 1 &&
              strcmp(report->invariants[0].symbol, "pkg_b_value") == 0);
    codeindex_inventory_free(report);
    if (!ci_failures) TEST_DISCARD(system("rm -rf " CI_SCOPE));
}

int test_code_inventory(void)
{
    ci_failures = 0;
    CI_ASSERT(ci_fixture());
    CI_ASSERT(ci_app_fixture());
    CI_ASSERT(ci_test_room_fixture());
    struct ci_inventory_report *first = codeindex_inventory_analyze(CI_FIX);
    CI_ASSERT(first != NULL);
    if (!first) return 1;
    ci_include_work_once();
    ci_registered_root_checks(first);

    const struct ci_inventory_capability *demo = ci_cap(
        first, "platform/modules/demo/include/demo/demo.h");
    const struct ci_inventory_capability *package = ci_cap(
        first, "contexts/commons/packages/zmini/include/zmini/zmini.h");
    const struct ci_inventory_capability *other = ci_cap(
        first, "platform/modules/demo/include/demo/other.h");
    ci_capability_checks(demo, package, other);
    char *inventory_text = ci_render(first);
    CI_ASSERT(first->capability_count == 4);
    CI_ASSERT(ci_cap(first, "apps/z23android/include/demo/demo.h") == NULL);
    CI_ASSERT(inventory_text != NULL);
    CI_ASSERT(inventory_text && strstr(inventory_text, "apps/z23android/") == NULL);
    free(inventory_text);

    const struct ci_inventory_symbol *validate = ci_symbol(
        first, demo, "demo_validate");
    const struct ci_inventory_symbol *stub = ci_symbol(first, demo, "demo_stub");
    ci_test_room_uses(first, demo);
    const struct ci_inventory_symbol *demo_local = ci_symbol(
        first, demo, "local_pick");
    const struct ci_inventory_symbol *other_local = ci_symbol(
        first, other, "local_pick");
    const struct ci_inventory_symbol *platform = ci_symbol(
        first, demo, "demo_platform");
    ci_symbol_checks(validate, stub, platform);
    ci_tagged_return_checks(first, demo);
    ci_local_symbol_checks(first, demo_local, other_local);

    bool exact = false, shape = false, stub_gap = false, platform_gap = false;
    bool platform_constant_arm = false, platform_real_arm = false;
    ci_duplicate_scan(first, &exact, &shape);
    ci_invariant_scan(first, &stub_gap, &platform_gap);
    ci_definition_arm_scan(first, &platform_constant_arm, &platform_real_arm);
    CI_ASSERT(exact);
    CI_ASSERT(shape);
    CI_ASSERT(stub_gap);
    CI_ASSERT(platform_gap);
    CI_ASSERT(platform_constant_arm);
    CI_ASSERT(platform_real_arm);
    ci_semantic_known_answers(first);
    CI_ASSERT(ci_tagged_fixture());
    ci_tag_led_checks();
    CI_ASSERT(ci_arm_index_fixture());
    ci_arm_index_checks();

    struct ci_inventory_report *same = codeindex_inventory_analyze(CI_FIX);
    CI_ASSERT(same != NULL);
    CI_ASSERT(same && memcmp(first->source_root_sha3,
                             same->source_root_sha3, 32) == 0);
    codeindex_inventory_free(same);
    ci_render_shift_invariance();
    CI_ASSERT(ci_write(CI_FIX "/contexts/commons/packages/zmini/src/zmini.c",
        "#include \"zmini/zmini.h\"\n"
        "int zmini_add(int a, int b) { return a + b + 0; }\n"));
    struct ci_inventory_report *changed = codeindex_inventory_analyze(CI_FIX);
    CI_ASSERT(changed != NULL);
    CI_ASSERT(changed && memcmp(first->source_root_sha3,
                                changed->source_root_sha3, 32) != 0);
    codeindex_inventory_free(changed);
    codeindex_inventory_free(first);
    ci_include_resolution_lifetime();
    ci_parallel_wave_determinism();
    ci_scope_checks();
    if (!ci_failures)  TEST_DISCARD(system("rm -rf " CI_FIX));
    printf("  code_inventory: %s\n", ci_failures ? "FAIL" : "PASS");
    return ci_failures ? 1 : 0;
}
