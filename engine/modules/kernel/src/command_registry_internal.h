/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * command_registry_internal.h — the command registry's PRIVATE surface.
 *
 * zcl_command_registry_*() in kernel/command_registry.h is the module's
 * public contract. These names are not: they exist only because the
 * complexity and file-size ceilings split one translation unit into the
 * command_registry_*.c family, and a sibling TU still has to call across
 * the seam. Nothing outside engine/modules/kernel/src/ may include this
 * header; a caller that needs one of these needs a public entry point
 * instead.
 *
 * Declarations are grouped by the TU that DEFINES them. */

#ifndef ZCL_KERNEL_COMMAND_REGISTRY_INTERNAL_H
#define ZCL_KERNEL_COMMAND_REGISTRY_INTERNAL_H

#include "kernel/command_registry.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Defined in command_registry_input_budget.c. */
bool command_registry_confined_descriptor(const struct zcl_command_spec *spec,
    const char *key, struct zcl_command_input_descriptor *out);

/* ── command_registry_devagent_input.c ─────────────────────────────────
 * The dev-agent arm of zcl_command_registry_input_validate()'s per-key
 * type rules. */
bool command_registry_devagent_input_extra_bool_key(const char *key);
bool command_registry_devagent_input_seq_ok(const struct json_value *value);
/* fleet.board.list keys that are text even when they look like a number: a
 * 64-hex post id, or an agent name a shell typed as --agent=42. */
bool command_registry_board_list_text_key(const char *path, const char *key);
bool command_registry_devagent_integer_descriptor(
    const char *key, struct zcl_command_input_descriptor *out);
/* dev.land.speculate train_width and budget_ms keys. */
bool command_registry_dev_control_descriptor(
    const struct zcl_command_spec *spec, const char *key,
    struct zcl_command_input_descriptor *out);
bool zcl_command_registry_devagent_input_ok(const char *path, const char *key,
                                            const struct json_value *value,
                                            bool *type_ok);

/* ── command_registry_input_types.c ────────────────────────────────────
 * The rest of the per-key JSON type/range rules behind
 * zcl_command_registry_input_validate(). command_registry_input_value_type_ok()
 * returns true when this arm owns `key` (even if *type_ok is false). */
bool command_registry_key_in_set(const char *key, const char *const *keys,
                                 size_t count);
bool command_registry_input_value_type_ok(const struct zcl_command_spec *spec,
                                          const char *key,
                                          const struct json_value *value,
                                          bool *type_ok);
bool command_registry_input_key_declared(const struct zcl_command_spec *spec,
                                         const struct json_value *input,
                                         size_t i, char *why, size_t why_size);
bool command_registry_input_type_why(const char *key,
                                     const struct json_value *value, char *why,
                                     size_t why_size);

/* ── command_registry_mcp_telemetry_input.c ───────────────────────────
 * Leaf-scoped types for the ops.telemetry.mcp.* keys; the last arm of
 * command_registry_leaf_special_descriptor's chain in input_budget.c. */
bool command_registry_mcp_telemetry_descriptor(
    const struct zcl_command_spec *spec, const char *key,
    struct zcl_command_input_descriptor *out);

/* Leaf descriptors shared by schema/type validation and inbox refusal text.
 * Internal callers supply non-NULL arguments and a zeroed output. */
bool command_registry_leaf_special_descriptor(const struct zcl_command_spec *spec,
    const char *key, struct zcl_command_input_descriptor *out);
bool command_registry_board_inbox_descriptor(const struct zcl_command_spec *spec,
    const char *key, struct zcl_command_input_descriptor *out);

/* ── command_registry_input_validate.c ──────────────────────────────── */
const char *command_registry_required_discovery_key(const char *path);
bool command_registry_input_required_discovery(
    const struct zcl_command_spec *spec, const struct json_value *input,
    char *why, size_t why_size);

/* ── command_registry_path.c ───────────────────────────────────────────
 * Path/CSV/branch predicates and the word-by-word resolve walk. */
bool command_registry_copy_string(char *out, size_t out_size, const char *value);
bool command_registry_path_valid(const char *path);
bool command_registry_csv_token_equal(const char *csv, const char *value);
bool command_registry_fold_equal(const char *a, size_t an, const char *b,
                                 size_t bn);
bool command_registry_csv_token_fold_equal(const char *csv, const char *value);
bool command_registry_csv_valid_paths(const char *csv);
bool command_registry_is_branch(const struct zcl_command_spec *spec);
bool command_registry_enum_values_valid(const struct zcl_command_spec *spec);
bool command_registry_resolve_word_ok(const char *word);
void command_registry_resolve_accept(
    const struct zcl_command_spec *found, bool alias, size_t count,
    const struct zcl_command_spec **best, size_t *best_count, bool *best_alias,
    char *invoked, size_t invoked_size, const char *candidate);
/* Appends ".<word>" (or "<word>" at *pos == 0) to `candidate`, which holds
 * `candidate_size` bytes. Refuses — leaving *pos unchanged — when the
 * result would not fit. */
bool command_registry_resolve_append(char *candidate, size_t candidate_size,
                                     size_t *pos, const char *word);

/* ── command_registry.c ────────────────────────────────────────────────
 * The registry's own state: the per-leaf latency ring. */
bool command_registry_latency_ring_p99(
    const struct zcl_command_registry *registry,
    const struct zcl_command_spec *spec, int64_t *p99_us, uint32_t *count);

/* ── command_registry_describe.c ───────────────────────────────────────
 * Describe/menu document assembly. */
bool command_registry_push_string_array_csv(struct json_value *object,
                                            const char *key, const char *csv);

/* ── command_registry_reply.c ──────────────────────────────────────────
 * Reply serialization and the budgeted JSON writer. */
struct agent_spend_policy_decision;
enum command_serialize_failure {
    COMMAND_SERIALIZE_ENVELOPE,
    COMMAND_SERIALIZE_NEXT,
    COMMAND_SERIALIZE_BUDGET
};

size_t command_registry_write_bounded_json(struct json_value *root, char *out,
                                           size_t out_size,
                                           size_t contract_budget);
bool command_registry_reply_add_describe_next(
    struct zcl_command_reply *reply, const struct zcl_command_spec *spec,
    const char *reason);
bool command_registry_push_error(struct json_value *root,
                                 const struct zcl_command_spec *spec,
                                 const struct zcl_command_error *error,
                                 const struct json_value *facts);
const char *command_registry_wiki_effect(const struct zcl_command_spec *spec,
                                         const struct zcl_command_error *error);
bool command_registry_effect_possible(const char *effect,
                                      const struct zcl_command_error *error);
bool command_registry_push_next_array(
    struct json_value *root, const struct zcl_command_reply *reply,
    const struct zcl_command_registry *registry,
    const struct zcl_command_spec *current_spec,
    enum command_serialize_failure *failure);
size_t command_registry_serialize_reply(
    const struct zcl_command_registry *registry,
    const struct zcl_command_spec *spec, struct zcl_command_reply *reply,
    bool invoked_by_alias, uint64_t request_sequence, int64_t elapsed_us,
    size_t budget_bytes, bool agent_session_presented,
    const struct agent_spend_policy_decision *policy, char *out,
    size_t out_size, enum command_serialize_failure *failure);
bool command_registry_success_data_budget(
    const struct zcl_command_spec *spec, bool invoked_by_alias,
    size_t budget_bytes, bool agent_session_presented,
    const struct agent_spend_policy_decision *policy, size_t *usable);

/* ── command_registry_replace.c ────────────────────────────────────────
 * Pre-publish checks for zcl_command_registry_replace_batch(). */
bool command_registry_replace_validate(
    const struct zcl_command_registry *registry,
    const struct zcl_command_handler_override *overrides, size_t count,
    char *why, size_t why_sz);

/* ── command_registry_execute.c ────────────────────────────────────────
 * The handler call itself, with its timing and spend-policy bookkeeping. */
void command_registry_execute_run(
    const struct zcl_command_spec *spec,
    const struct zcl_command_context *context, const struct json_value *input,
    zcl_command_handler_fn handler, bool invoked_by_alias,
    const char *invoked_name, const char *view, size_t budget_bytes,
    size_t max_items, const char *cursor, struct zcl_command_reply *reply,
    struct agent_spend_policy_decision *policy);

/* ── command_registry_search_terms.c ───────────────────────────────────
 * Tokenized, stemmed, synonym-aware scoring behind discover.search. */
#define SEARCH_WORD_MAX 24U
#define SEARCH_TERMS_MAX 8U
#define SEARCH_SLOTS_MAX 40U
struct search_slot {
    char stem[SEARCH_WORD_MAX];
    size_t term;
    bool syn;
};
struct search_query {
    size_t terms;
    size_t slots;
    bool first[128]; /* initial letters of slot stems: cheap pre-filter */
    struct search_slot slot[SEARCH_SLOTS_MAX];
};
void command_registry_search_stem(char *word);
bool command_registry_search_query_parse(const char *normalized,
                                         struct search_query *query);
int command_registry_search_term_score(const struct zcl_command_spec *spec,
                                       const struct search_query *query);

#ifdef __cplusplus
}
#endif

#endif /* ZCL_KERNEL_COMMAND_REGISTRY_INTERNAL_H */
