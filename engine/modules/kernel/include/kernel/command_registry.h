/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Canonical command registry shared by native, REST, and RPC adapters. The
 * registry owns command identity and policy; transport
 * adapters only normalize input and render the bounded result.
 */

#ifndef ZCL_KERNEL_COMMAND_REGISTRY_H
#define ZCL_KERNEL_COMMAND_REGISTRY_H

#include "base/frame.h"
#include "json/json.h"

#include <stdbool.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Shared by dev.land forecast input and train formation. */
#define ZCL_LAND_TRAIN_MAX 16

/* Root menu byte budget: every root is listed as the same fixed 5-field
 * child summary the branch menus use (~130 bytes per root), with about one
 * root of headroom so adding a root is deliberate; raised from 2048 for the
 * plugin root, the fifteenth, and to 2560 for the lab root, the seventeenth. */
#define ZCL_COMMAND_ROOT_BUDGET 2560U
/* Branch menu byte budget: each branch lists its immediate children as a
 * fixed 5-field summary (path, summary, risk, latency, availability), so
 * size grows one summary per leaf. The ceiling keeps accidental
 * branch-document growth fail-closed. */
#define ZCL_COMMAND_BRANCH_BUDGET 3584U
/* Covers the per-leaf `semantics` contract and effective `budget_bytes`
 * the describe document emits. */
#define ZCL_COMMAND_SPEC_BUDGET 2816U
#define ZCL_COMMAND_STATUS_BUDGET 2048U
#define ZCL_COMMAND_ERROR_BUDGET 3072U
#define ZCL_COMMAND_RESULT_BUDGET 4096U
#define ZCL_COMMAND_LIST_BUDGET 8192U
/* Complete, unpaged catalogs whose bounded row count legitimately exceeds the
 * ordinary list ceiling. Prefer ZCL_COMMAND_LIST_BUDGET for paged lists. */
#define ZCL_COMMAND_EXTENDED_LIST_BUDGET 16384U
/* The registry ceiling (see command_registry_validate.c): a list whose rows are
 * whole signed posts, so a page of dozens still fits one reply. */
#define ZCL_COMMAND_LARGE_LIST_BUDGET 65536U
#define ZCL_COMMAND_SEARCH_LIMIT 5U
#define ZCL_COMMAND_MAX_NEXT 3U
#define ZCL_COMMAND_MAX_PATH 128U
/* FLOOR on the bytes a single `--input` document may occupy, not the ceiling.
 * The real per-leaf ceiling is zcl_command_registry_input_budget_bytes(),
 * which sums the declared keys' own value bounds; this constant only keeps a
 * leaf whose keys are all small from being handed a frame too tight for
 * an otherwise-valid document. Never compare an
 * input length against this directly — ask the budget function. */
#define ZCL_COMMAND_MAX_INPUT 16384U
/* Per-key input value bounds, shared by command_registry_input_validate.c,
 * command_registry_input_budget.c's read-frame sizing, and
 * command_registry_devagent_input.c's dev.agent-leaf rules — one constant
 * per bound so no two of those translation units can drift apart.
 * ZCL_COMMAND_INPUT_STR_MAX is the DEFAULT string bound for any key the
 * chain does not name (see zcl_command_registry_input_str_max()); `files`
 * (and `requested`, which shares its shape) is an ARRAY key, so its bound
 * is the two numbers below instead of one. */
#define ZCL_COMMAND_INPUT_STR_MAX 4096u
/* Existing app.edit replacement-file bound; not a generic string/frame cap. */
#define ZCL_COMMAND_APP_EDIT_CONTENT_MAX (1024u * 1024u)
#define ZCL_COMMAND_INPUT_FILES_MAX_ITEMS 256u
#define ZCL_COMMAND_INPUT_FILES_PATH_MAX 1024u

enum zcl_command_layer {
    ZCL_COMMAND_LAYER_ROOT = 0,
    ZCL_COMMAND_LAYER_CORE,
    ZCL_COMMAND_LAYER_APP,
    ZCL_COMMAND_LAYER_DEV,
    ZCL_COMMAND_LAYER_OPS,
    ZCL_COMMAND_LAYER_DISCOVER,
    ZCL_COMMAND_LAYER_CODE,
};

enum zcl_command_effect {
    ZCL_COMMAND_EFFECT_READ = 0,
    ZCL_COMMAND_EFFECT_MUTATE,
    ZCL_COMMAND_EFFECT_DESTRUCTIVE,
};

enum zcl_command_risk {
    ZCL_COMMAND_RISK_READ = 0,
    ZCL_COMMAND_RISK_APP_WRITE,
    ZCL_COMMAND_RISK_WALLET,
    ZCL_COMMAND_RISK_CORE_RECOVERY,
    ZCL_COMMAND_RISK_DESTRUCTIVE,
    ZCL_COMMAND_RISK_DEV_MUTATION,
};

enum zcl_command_scope {
    ZCL_COMMAND_SCOPE_LOCAL = 0,
    ZCL_COMMAND_SCOPE_NODE,
    ZCL_COMMAND_SCOPE_DEV_LANE,
    ZCL_COMMAND_SCOPE_OFFLINE_COPY,
};

enum zcl_command_authority {
    ZCL_COMMAND_AUTH_PUBLIC = 0,
    ZCL_COMMAND_AUTH_OPERATOR,
    ZCL_COMMAND_AUTH_OWNER,
};

enum zcl_command_availability {
    ZCL_COMMAND_READY = 0,
    ZCL_COMMAND_COMPAT,
    ZCL_COMMAND_PLANNED,
};

enum zcl_command_mode {
    ZCL_COMMAND_MODE_BRANCH = 0,
    ZCL_COMMAND_MODE_SYNC,
    ZCL_COMMAND_MODE_JOB,
    ZCL_COMMAND_MODE_STREAM,
};

enum zcl_command_latency {
    ZCL_COMMAND_LATENCY_INSTANT = 0,
    ZCL_COMMAND_LATENCY_FAST,
    ZCL_COMMAND_LATENCY_FOREGROUND,
    ZCL_COMMAND_LATENCY_BACKGROUND,
    ZCL_COMMAND_LATENCY_PERSISTENT,
    /* An operator-invoked maintenance leaf that walks real files (a local
     * index rebuild, a re-scan) rather than answering from already-loaded
     * state: bounded, but by design slower than any dispatch-latency tier
     * above (e.g. dev.index.ingest; 5000 ms ceiling). */
    ZCL_COMMAND_LATENCY_MAINTENANCE,
};

/* Per-latency-bucket dispatch budget in milliseconds. This kernel-owned
 * contract gives every native leaf an explicit dispatch ceiling. */
#define ZCL_COMMAND_LATENCY_BUDGET_INSTANT_MS     50
#define ZCL_COMMAND_LATENCY_BUDGET_FAST_MS        250
#define ZCL_COMMAND_LATENCY_BUDGET_FOREGROUND_MS  750
#define ZCL_COMMAND_LATENCY_BUDGET_BACKGROUND_MS  900
#define ZCL_COMMAND_LATENCY_BUDGET_PERSISTENT_MS  900
#define ZCL_COMMAND_LATENCY_BUDGET_MAINTENANCE_MS 5000

/* >= the compiled catalog's leaf count; sized with headroom for the per-leaf
 * latency-sample ring. engine/composition/src/command_catalog.c asserts against
 * this at compile time (size guard). */
/* Sized above the declarative catalog with deliberate growth room. The config
 * catalog has a compile-time assertion against this fixed side table. */
#define ZCL_COMMAND_LATENCY_TABLE_MAX 1280U

/* Maps a leaf's declared `latency` enum to its dispatch budget in ms. Pure,
 * total: an out-of-range value falls back to the PERSISTENT/900ms ceiling,
 * never 0 or undefined behavior. */
int64_t zcl_command_latency_budget_ms(enum zcl_command_latency latency);

enum zcl_command_cost {
    ZCL_COMMAND_COST_TINY = 0,
    ZCL_COMMAND_COST_LOW,
    ZCL_COMMAND_COST_MODERATE,
    ZCL_COMMAND_COST_HIGH,
    ZCL_COMMAND_COST_STREAM,
};

enum zcl_command_confirmation {
    ZCL_COMMAND_CONFIRM_NONE = 0,
    ZCL_COMMAND_CONFIRM_IDEMPOTENCY,
    ZCL_COMMAND_CONFIRM_PLAN_COMMIT,
};

enum zcl_command_status {
    ZCL_COMMAND_STATUS_PASSED = 0,
    ZCL_COMMAND_STATUS_ACCEPTED,
    ZCL_COMMAND_STATUS_BLOCKED,
    ZCL_COMMAND_STATUS_FAILED,
};

enum zcl_command_exit {
    ZCL_COMMAND_EXIT_OK = 0,
    ZCL_COMMAND_EXIT_FAILED = 1,
    ZCL_COMMAND_EXIT_INVALID = 2,
    ZCL_COMMAND_EXIT_BLOCKED = 3,
    ZCL_COMMAND_EXIT_DENIED = 4,
    ZCL_COMMAND_EXIT_TRANSIENT = 5,
    ZCL_COMMAND_EXIT_INTERNAL = 6,
};

enum zcl_command_lane {
    ZCL_COMMAND_LANE_LOCAL = 1U << 0,
    ZCL_COMMAND_LANE_DEV = 1U << 1,
    ZCL_COMMAND_LANE_CANONICAL = 1U << 2,
    ZCL_COMMAND_LANE_SOAK = 1U << 3,
    ZCL_COMMAND_LANE_OFFLINE_COPY = 1U << 4,
    ZCL_COMMAND_LANE_ALL_NODE = ZCL_COMMAND_LANE_DEV |
                                ZCL_COMMAND_LANE_CANONICAL |
                                ZCL_COMMAND_LANE_SOAK,
};

enum zcl_command_capability {
    ZCL_COMMAND_CAP_NONE = 0,
    ZCL_COMMAND_CAP_CHAIN_READ = UINT64_C(1) << 0,
    ZCL_COMMAND_CAP_APP_MANIFEST_READ = UINT64_C(1) << 1,
    ZCL_COMMAND_CAP_APP_SIMULATE = UINT64_C(1) << 2,
    ZCL_COMMAND_CAP_CHECKOUT_READ = UINT64_C(1) << 3,
    ZCL_COMMAND_CAP_CHECKOUT_WRITE = UINT64_C(1) << 4,
    ZCL_COMMAND_CAP_DEV_STATE_READ = UINT64_C(1) << 5,
    ZCL_COMMAND_CAP_DEV_STATE_WRITE = UINT64_C(1) << 6,
    ZCL_COMMAND_CAP_PROCESS_EXEC = UINT64_C(1) << 7,
    ZCL_COMMAND_CAP_TEST_RUN = UINT64_C(1) << 8,
    ZCL_COMMAND_CAP_COMPILER = UINT64_C(1) << 9,
    ZCL_COMMAND_CAP_HOTSWAP = UINT64_C(1) << 10,
    ZCL_COMMAND_CAP_DEV_ACTIVATE = UINT64_C(1) << 11,
    ZCL_COMMAND_CAP_WALLET_REQUEST = UINT64_C(1) << 12,
    ZCL_COMMAND_CAP_ZNAM = UINT64_C(1) << 13,
    ZCL_COMMAND_CAP_WEB = UINT64_C(1) << 14,
    ZCL_COMMAND_CAP_ONION = UINT64_C(1) << 15,
    ZCL_COMMAND_CAP_P2P_TOPIC = UINT64_C(1) << 16,
};

enum zcl_command_trait {
    ZCL_COMMAND_TRAIT_NONE = 0,
    ZCL_COMMAND_TRAIT_DETERMINISTIC = 1U << 0,
    ZCL_COMMAND_TRAIT_REVERSIBLE = 1U << 1,
    ZCL_COMMAND_TRAIT_IDEMPOTENT = 1U << 2,
    ZCL_COMMAND_TRAIT_DRY_RUN = 1U << 3,
    ZCL_COMMAND_TRAIT_DEV_ONLY = 1U << 4,
    /* May create only a bounded native window/process and return bounded
     * display input. It carries no domain write or software authority. */
    ZCL_COMMAND_TRAIT_DISPLAY_ONLY = 1U << 5,
    /* Default CLI rendering is a human/AI-readable prose block built from
     * reply->data, not the JSON envelope; --format=json (or --json) still
     * pins the structured envelope, rendered from that same data object, so
     * the two can never disagree. See tools/command/native_command.c's
     * prose-leaf render path. */
    ZCL_COMMAND_TRAIT_PROSE = 1U << 6,
    /* A successful reply intentionally contains secret material. Every
     * native transport owner must retire its private copies after last use. */
    ZCL_COMMAND_TRAIT_SECRET_OUTPUT = 1U << 7,
};

enum zcl_command_transport {
    ZCL_COMMAND_TRANSPORT_NONE = 0,
    ZCL_COMMAND_TRANSPORT_NATIVE = 1U << 0,
    ZCL_COMMAND_TRANSPORT_REST = 1U << 1,
    /* Bits 2 and 3 are retired; keep RPC at bit 4 for persisted catalogs. */
    ZCL_COMMAND_TRANSPORT_RPC = 1U << 4,
};

struct zcl_command_spec;
struct zcl_command_registry;

/* Caller-owned bounded cleanup storage outlives dispatch and every retained
 * owner. release uses checked ** ownership: false may retain or consume it.
 * release_failed is sticky; later retry cannot validate an earlier result. */
#define ZCL_COMMAND_CLEANUP_SLOTS_MAX 2u
struct zcl_command_cleanup_slot {
    void *owner;
    bool (*release)(void **owner);
    bool release_failed;
};
struct zcl_command_invocation_runtime {
    bool (*cancelled)(void *context);
    void *cancel_context;
    /* Reserve initialized exclusive empty slots before input reads. Caller
     * retains them through cleanup retry; no replacement of occupied slots. */
    bool (*reserve_cleanup)(void *context, unsigned count,
                            struct zcl_command_cleanup_slot **slots);
    void *cleanup_context;
};

struct zcl_command_context {
    const struct zcl_command_registry *registry;
    const char *source_root;
    const char *operator_lane;
    uint64_t granted_capabilities;
    /* The highest command authority this session may exercise. Dispatch fails
     * closed with AUTHORITY_DENIED when spec->authority exceeds it. A
     * zero-initialized context therefore defaults to ZCL_COMMAND_AUTH_PUBLIC
     * (the least-privilege floor); real sessions raise it from their role via
     * authz_ceiling_for_role(). A NULL context bypasses the check entirely. */
    enum zcl_command_authority authority_ceiling;
    /* Agent spend-policy session id (agent_sessions.session_id), presented
     * per-invocation by a bounded agent. Dispatch consults
     * agent_spend_policy_check() before running a spend-shaped handler and
     * fails closed with the policy's why token on refusal. NULL (the
     * zero-initialized default) is the local operator and is explicitly
     * exempt — a zero-init context is unaffected. */
    const char *agent_session;
    const struct zcl_command_invocation_runtime *invocation;
    bool one_shot_process; /* Internal argv process exits after this dispatch. */
    bool machine_output; /* Explicit CLI JSON response mode. */
    bool dev_build;
    /* MCP front door: a mutating leaf with a plan/confirm flow plans first
     * here and writes only on plan_id + confirm:true. The CLI leaves it false. */
    bool plan_first;
};

struct zcl_command_request {
    const struct zcl_command_spec *spec;
    const struct zcl_command_context *context;
    const struct json_value *input;
    const char *view;         /* "summary" | "normal" | "full" (default) */
    size_t budget_bytes;      /* 0 = contract default (never raises the cap) */
    /* Conservative serialized-data allowance for a PASSED reply retaining
     * spec->output_schema and no next entries. The registry measures its own
     * envelope with this invocation's authority/alias and maximum timing
     * widths. A changed schema/status/next invalidates the allowance; final
     * serialization always enforces the cap. False means an older/direct
     * caller supplied no allowance; true with zero means no data fits. */
    bool success_data_budget_provided;
    size_t success_data_budget;
    size_t max_items;         /* 0 = unbounded; bounds a --view=full page */
    const char *cursor;       /* opaque page cursor for --view=full, or NULL */
    bool invoked_by_alias;
    const char *invoked_name;
    /* True once the agent spend policy has already ruled on THIS invocation
     * (set by zcl_command_registry_execute_json after its gate allows). A
     * handler that dispatches onward in-process — vault_dispatch is the only
     * one — must not re-run the gate: the amount it would present is the same
     * amount already authorized and debited, so a second run charges the
     * window twice and can refuse a spend the caller is entitled to. It
     * re-checks nothing and records nothing; the kernel gate is the single
     * accounting point per invocation. */
    bool agent_policy_settled;
};

struct zcl_command_next {
    char command[ZCL_COMMAND_MAX_PATH];
    char input_json[512];
    char reason[160];
};

struct zcl_command_error {
    char code[64];
    char message[192];
    char phase[64];
    char current_state[64];
    char next_action[256];
    char evidence[256];
    char failure_id[96];
    bool retryable;
    bool human_action_required;
    bool mutated;
};

struct zcl_command_reply {
    enum zcl_command_status status;
    enum zcl_command_exit exit_code;
    const char *data_schema;
    struct json_value data;
    struct zcl_command_error error;
    struct zcl_command_next next[ZCL_COMMAND_MAX_NEXT];
    size_t next_count;
    /* The call's scratch: released by zcl_command_reply_free. */
    struct zcl_frame scratch;
};

typedef void (*zcl_command_handler_fn)(const struct zcl_command_request *request,
                                       struct zcl_command_reply *reply);

struct zcl_command_spec {
    const char *path;
    const char *parent;
    const char *aliases;
    const char *summary;
    /* One-line OUTPUT-interpretation contract: the source, freshness, units,
     * and completeness of `data` — not a restatement of `summary`. Required
     * and distinct from summary on every READY leaf; empty on branches. */
    const char *semantics;
    const char *tags;
    const char *input_schema;
    const char *output_schema;
    const char *input_keys;
    const char *positional_keys;
    const char *example;
    const char *availability_reason;
    const char *compat_target;
    /* Per-leaf response byte budget: 0 selects the kind default (RESULT/ERROR),
     * else clamps the success envelope to this cap. Validated to 0 or
     * [256, 65536]. Set only where the default is obviously wrong (list-shaped
     * leaves that legitimately need the larger LIST budget). */
    int budget_bytes;
    enum zcl_command_layer layer;
    enum zcl_command_effect effect;
    enum zcl_command_risk risk;
    enum zcl_command_scope scope;
    enum zcl_command_authority authority;
    enum zcl_command_availability availability;
    enum zcl_command_mode mode;
    enum zcl_command_latency latency;
    enum zcl_command_cost cost;
    enum zcl_command_confirmation confirmation;
    uint32_t allowed_lanes;
    uint64_t required_capabilities;
    uint32_t traits;
    uint32_t transports;
    zcl_command_handler_fn handler;
};

struct zcl_command_registry {
    const struct zcl_command_spec *commands;
    size_t count;
};

#ifdef ZCL_TESTING
/* Synthetic serialization evidence only; this does not authorize a session
 * or exercise policy evaluation/debit. It uses the real sizing/serialization
 * owners so tests can force timing widths and escaped authority strings. */
struct zcl_command_budget_fixture {
    const char *authority_evidence;
    int64_t debited_zat, remaining_zat, elapsed_us;
    size_t budget_bytes;
    bool presented, alias;
};
bool zcl_command_registry_test_success_budget(
    const struct zcl_command_spec *spec, struct zcl_command_reply *reply,
    const struct zcl_command_budget_fixture *fixture, size_t *usable,
    char *wire, size_t wire_size, size_t *wire_bytes);
/* Serialize with the actual registry, including validated failure next actions. */
size_t zcl_command_registry_test_reply_wire(
    const struct zcl_command_registry *registry, const struct zcl_command_spec *spec,
    struct zcl_command_reply *reply, char *wire, size_t wire_size);
/* Exercise validated next actions with synthetic maximum-width authority. */
size_t zcl_command_registry_test_reply_wire_fixture(
    const struct zcl_command_registry *registry, const struct zcl_command_spec *spec,
    struct zcl_command_reply *reply, const struct zcl_command_budget_fixture *fixture,
    char *wire, size_t wire_size);
#endif

void zcl_command_reply_init(struct zcl_command_reply *reply,
                            const char *data_schema);
void zcl_command_reply_free(struct zcl_command_reply *reply);
/* Zeroed scratch that dies with the reply: a handler allocates from it and
 * writes no free, because zcl_command_reply_free releases it on every path.
 * Memory that must outlive the call keeps an explicit owner instead. The
 * label is the handler's own, so fault injection by label still holds.
 * NULL when reply is NULL or the frame cannot grow. */
void *zcl_reply_alloc(struct zcl_command_reply *reply, size_t size, const char *label);
void zcl_command_reply_fail(struct zcl_command_reply *reply,
                            enum zcl_command_status status,
                            enum zcl_command_exit exit_code,
                            const char *code, const char *phase,
                            bool retryable, bool mutated,
                            const char *message, const char *evidence);
bool zcl_command_reply_add_next(struct zcl_command_reply *reply,
                                const char *command, const char *input_json,
                                const char *reason);

bool zcl_command_registry_validate(const struct zcl_command_registry *registry,
                                   char *why, size_t why_size);
const struct zcl_command_spec *zcl_command_registry_find(
    const struct zcl_command_registry *registry, const char *path_or_alias,
    bool *was_alias);
/* Writes into `out` the declared input key of `spec` that `key` names: the
 * exact spelling when declared, else the one declared key that differs only
 * by '-' versus '_'. False when neither matches or `out` is too small. */
bool zcl_command_registry_input_key_canonical(
    const struct zcl_command_spec *spec, const char *key, char *out,
    size_t out_size);
const struct zcl_command_spec *zcl_command_registry_resolve_words(
    const struct zcl_command_registry *registry,
    const char *const *words, size_t word_count, size_t *consumed,
    bool *was_alias, char *invoked, size_t invoked_size);
bool zcl_command_registry_input_validate(const struct zcl_command_spec *spec,
                                         const struct json_value *input,
                                         char *why, size_t why_size);
/* True when the declared input key `key` of `spec` accepts a JSON boolean, i.e.
 * it is a switch rather than a value-carrying key. Undeclared keys are false. */
bool zcl_command_registry_input_key_is_boolean(
    const struct zcl_command_spec *spec, const char *key);
/* Turn a rejection from the call above into a message that NAMES the keys the
 * leaf accepts: "<why>; accepted input keys: <a,b,c>", or "…; this command
 * accepts no input keys" for an empty-input leaf.
 *
 * Naming the accepted keys saves the caller a second lookup; every transport
 * that rejects input should render this.
 *
 * Writes a NUL-terminated string into `out` and returns its length.
 *
 * Header-only (like base/text_fit.h): it reads one field of a spec the caller
 * holds and formats a string, so it needs no link edge. */
static inline size_t zcl_command_registry_input_reject_detail(
    const struct zcl_command_spec *spec, const char *why,
    char *out, size_t cap)
{
    if (!out || cap == 0) return 0;
    const char *keys = spec && spec->input_keys ? spec->input_keys : "";
    int n;
    if (keys[0])
        n = snprintf(out, cap, "%s; accepted input keys: %s",
                     why ? why : "invalid input", keys);
    else
        n = snprintf(out, cap, "%s; this command accepts no input keys",
                     why ? why : "invalid input");
    if (n < 0) { out[0] = '\0'; return 0; }
    return (size_t)n < cap ? (size_t)n : cap - 1;
}
/* Maximum characters a STRING value for `key` may carry. This is the same
 * answer zcl_command_registry_input_validate() enforces — it calls this
 * function — so a caller sizing a buffer or a frame can never disagree with
 * the validator. Unknown/NULL keys get the conservative default. */
size_t zcl_command_registry_input_str_max(const char *key);
/* Shared transport descriptors for represented scalar and files-like shapes.
 * Strings and string-array items are nonempty; byte limits count UTF-8 bytes,
 * not JSON Schema characters. enum_values is a static CSV, or NULL.
 * required means required BY TRANSPORT only, never handler optionality.
 * This is not a complete schema or permission to dispatch a command.
 * Unknown, undeclared and path-special keys return false, with *out zeroed.
 * NULL spec/path/key/out returns false (a non-NULL out is zeroed). */
struct zcl_command_input_descriptor {
    enum json_type type;
    int64_t minimum;
    int64_t maximum;
    size_t max_bytes;
    bool required;
    size_t min_items;
    size_t max_items;
    size_t item_max_bytes;
    bool allows_empty_items;
    bool object_items;
    bool allows_string;
    const char *enum_values;
};
bool zcl_command_registry_input_descriptor(
    const struct zcl_command_spec *spec, const char *key,
    struct zcl_command_input_descriptor *out);
/* Largest `--input` document `spec` can legally carry, in bytes: the sum of
 * its declared keys' own value bounds plus JSON punctuation, floored at
 * ZCL_COMMAND_MAX_INPUT. This is the read/parse bound for every transport;
 * it exists so a reader can never truncate a document the validator would
 * have accepted, and can never buffer one the validator would refuse. */
size_t zcl_command_registry_input_budget_bytes(
    const struct zcl_command_spec *spec);
void zcl_command_registry_digest(const struct zcl_command_registry *registry,
                                 char out[72]);

size_t zcl_command_registry_menu_json(const struct zcl_command_registry *registry,
                                      const char *path, char *out,
                                      size_t out_size);
/* discover.describe's trait booleans, in one JSON "policy" object. A new
 * trait bit is one conjunct here. Header-only: it reads only the traits
 * bitmask the caller holds, so it needs no link edge (as with
 * zcl_command_registry_input_reject_detail above). */
static inline bool zcl_command_registry_describe_traits(
    struct json_value *policy, uint32_t traits)
{
    bool ok = json_push_kv_bool(
                  policy, "deterministic",
                  (traits & ZCL_COMMAND_TRAIT_DETERMINISTIC) != 0) &&
           json_push_kv_bool(policy, "idempotent",
                             (traits & ZCL_COMMAND_TRAIT_IDEMPOTENT) != 0) &&
           json_push_kv_bool(policy, "display_only",
                             (traits & ZCL_COMMAND_TRAIT_DISPLAY_ONLY) != 0) &&
           json_push_kv_bool(policy, "prose",
                             (traits & ZCL_COMMAND_TRAIT_PROSE) != 0);
    if ((traits & ZCL_COMMAND_TRAIT_SECRET_OUTPUT) != 0)
        ok = ok && json_push_kv_bool(policy, "secret_output", true);
    return ok;
}
size_t zcl_command_registry_describe_json(
    const struct zcl_command_registry *registry, const char *path,
    char *out, size_t out_size);
size_t zcl_command_registry_search_json(
    const struct zcl_command_registry *registry, const char *query,
    char *out, size_t out_size);
size_t zcl_command_registry_search_brief_json(
    const struct zcl_command_registry *registry, const char *query,
    char *out, size_t out_size);
size_t zcl_command_registry_execute_json(
    const struct zcl_command_registry *registry,
    const struct zcl_command_spec *spec,
    const struct zcl_command_context *context,
    const struct json_value *input,
    bool invoked_by_alias, const char *invoked_name,
    const char *view, size_t budget_bytes,
    size_t max_items, const char *cursor,
    char *out, size_t out_size, enum zcl_command_exit *exit_code);

/* ── Hot-swap leaf-handler override layer ─────────────────────────────
 *
 * A lock-free, all-or-nothing snapshot layer that re-points a bounded set of
 * READY read-only leaf handlers at runtime. Dispatch
 * (zcl_command_registry_execute_json) consults the active override snapshot
 * for the resolved leaf path before falling back to the immutable catalog
 * handler column; with no snapshot published the cost is a single atomic load
 * + NULL check. Published snapshots are NEVER freed — an in-flight dispatch
 * that acquired an older snapshot must be allowed to finish without a UAF
 * race.
 */
#define ZCL_COMMAND_HANDLER_OVERRIDE_MAX 64U

struct zcl_command_handler_override {
    const char *path;                 /* canonical READY read-only leaf path */
    zcl_command_handler_fn handler;   /* replacement handler (must be non-NULL) */
};

/* Bind the canonical registry used to validate override paths. Idempotent;
 * pass NULL to unbind. Must be set before zcl_command_registry_replace_batch
 * can succeed. */
void zcl_command_registry_set_active(const struct zcl_command_registry *registry);

/* Atomically replace a batch of leaf handlers. All-or-nothing: every override
 * path must resolve to an existing READY, read-only leaf in the bound registry
 * (destructive/mutating leaves and aliases are rejected) BEFORE anything is
 * cloned or published. On any failure the active snapshot is untouched and
 * `why` (when non-NULL, size why_sz) carries a one-line reason. `generation`
 * must be strictly greater than the active generation, or 0 to auto-increment.
 * In-flight readers observe the entire old or entire new override set, never a
 * torn one. Returns true on publish.
 *
 * `out_generation` (nullable) receives the generation THIS call published,
 * written under the same write lock that assigns it. Use it instead of a
 * follow-up zcl_command_registry_active_generation() call, which a
 * concurrent publisher can race. On a REFUSED
 * publish `out_generation` is left untouched. */
bool zcl_command_registry_replace_batch(
    uint32_t generation,
    const struct zcl_command_handler_override *overrides,
    size_t count, char *why, size_t why_sz, uint32_t *out_generation);

/* Active override-snapshot generation (0 = none published). */
uint32_t zcl_command_registry_active_generation(void);

/* True iff every RETIRED override snapshot (published but no longer active) has
 * drained to a zero in-flight dispatch refcount — no dispatch can still be
 * executing a superseded handler. A hot-swap loader polls this before it
 * dlcloses a superseded module .so (epoch/refcount quiesce; see
 * hotswap_activate). Lock-free; the publish list is append-only, never freed. */
bool zcl_command_registry_all_retired_quiesced(void);

/* Effective handler for `spec`: the active override for spec->path when one is
 * published, else spec->handler. NULL when neither exists. */
zcl_command_handler_fn zcl_command_registry_effective_handler(
    const struct zcl_command_spec *spec);

/* Drop all overrides (revert to the immutable catalog). Reset hook; publishes
 * an empty (NULL) snapshot. The previous snapshot is retired per the
 * never-free discipline. */
void zcl_command_registry_reset_overrides(void);

const char *zcl_command_layer_name(enum zcl_command_layer value);
const char *zcl_command_effect_name(enum zcl_command_effect value);
const char *zcl_command_risk_name(enum zcl_command_risk value);
const char *zcl_command_scope_name(enum zcl_command_scope value);
const char *zcl_command_authority_name(enum zcl_command_authority value);
const char *zcl_command_availability_name(enum zcl_command_availability value);
const char *zcl_command_mode_name(enum zcl_command_mode value);
const char *zcl_command_latency_name(enum zcl_command_latency value);
const char *zcl_command_cost_name(enum zcl_command_cost value);
const char *zcl_command_confirmation_name(enum zcl_command_confirmation value);
const char *zcl_command_status_name(enum zcl_command_status value);

#ifdef __cplusplus
}
#endif

#endif /* ZCL_KERNEL_COMMAND_REGISTRY_H */
