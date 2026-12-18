/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Helpers shared by the lab command leaves (run, test, show). */
#ifndef ZCL_TOOLS_COMMAND_LAB_PRIV_H
#define ZCL_TOOLS_COMMAND_LAB_PRIV_H

#include "command/lab.h"
#include "kernel/command_registry.h"

struct lab_ctx {
    struct lab_dirs dirs;
    struct lab_toolchain tc;
    struct lab_source src;
    char root[LAB_ROOT_HEX + 1];
    char legacy_root[LAB_ROOT_HEX + 1];
    /* Optional lab.check output. The caller supplies an empty value and
     * owns the parsed cases document on return. Inline arrays stay borrowed. */
    struct json_value *case_doc_out;
};

void lab_fail(struct zcl_command_reply *reply, const char *code,
              const char *phase, const char *message);
const char *lab_in_str(const struct zcl_command_request *rq, const char *key);
bool lab_in_bool(const struct zcl_command_request *rq, const char *key,
                 bool fallback);
bool lab_in_uint(const struct zcl_command_request *rq, const char *key,
                 uint32_t fallback, uint32_t max, uint32_t *out);

/* Load the source named by `file` (NULL for lab.show), the state directories
 * and the toolchain. On failure the reply carries the typed refusal. */
bool lab_ctx_open(struct lab_ctx *ctx, const char *file,
                  struct zcl_command_reply *reply);
/* Read source, paths and compiler identity; prepare writable state only on a miss. */
bool lab_ctx_read(struct lab_ctx *ctx, const char *file, struct zcl_command_reply *reply);
/* The same for a program that arrived as request text (`source`). */
bool lab_ctx_read_inline(struct lab_ctx *ctx, const char *source,
                         struct zcl_command_reply *reply);
/* Exactly one of `file` (a .c path) or `source` (the program as text, at most
 * LAB_SRC_MAX bytes). Writes the refusal and returns false for neither, both,
 * an empty value (LAB_BAD_INPUT) or an oversized source (LAB_TOO_LARGE);
 * otherwise exactly one of *file and *source is set and the other is NULL. */
bool lab_in_program(const struct zcl_command_request *rq, const char **file,
                    const char **source, struct zcl_command_reply *reply,
                    const char *usage);
bool lab_ctx_prepare(struct lab_ctx *ctx, struct zcl_command_reply *reply);
void lab_ctx_close(struct lab_ctx *ctx);
void lab_unconfined(struct zcl_command_reply *reply);
/* lab.run into reply; a caller-owned ctx (NULL: the leaf owns it) arrives
 * already loaded, as for lab_test_context, and the caller closes it. */
void lab_run_context(const struct zcl_command_request *request,
                     struct lab_ctx *ctx, struct zcl_command_reply *reply);

/* The request's `deps` member, or NULL when absent. */
const struct json_value *lab_in_deps(const struct zcl_command_request *rq);
/* Resolve `deps` (NULL or absent: none) against the package store under
 * `datadir`: every name must be installed and active, its transitive
 * dependencies are pulled in, and the lifecycle verifies every install tree.
 * Writes the typed refusal and returns false for a malformed member
 * (LAB_BAD_INPUT), an uninstalled name (LAB_DEP_MISSING) or an install tree
 * that fails verification (LAB_DEP_INVALID). *out is heap-allocated and NULL
 * when there is nothing to link; release it with lab_deps_free. */
bool lab_deps_resolve(const char *datadir, const struct json_value *deps,
                      struct lab_deps **out, struct zcl_command_reply *reply);
void lab_deps_free(struct lab_deps *deps);
/* Bind each resolved name, package root and installed build receipt ID.
 * Requests without deps keep their root. */
void lab_deps_hash(struct lab_hasher *h, const struct lab_deps *deps);
/* The receipt's deps array of {name, root, receipt_id}, absent when empty. */
bool lab_json_deps(struct json_value *out, const struct lab_deps *deps);

/* Test the already loaded source snapshot. Caller owns ctx and closes it;
 * promotion uses the same bytes for its subsequent release compilation. */
void lab_test_context(const struct zcl_command_request *request,
                            struct lab_ctx *ctx, struct zcl_command_reply *reply,
                            const struct json_value *cases);
typedef bool (*lab_promote_ready_fn)(void *context, struct zcl_command_reply *reply);
void lab_promote_with_ready(const struct zcl_command_request *request,
                            lab_promote_ready_fn ready, void *context,
                            struct zcl_command_reply *reply);
/* Borrow request cases or retain file text until the caller copies the value.
 * file_view is non-owning: free file_text, never json_free file_view.
 * The caller owns parsed and must json_free it. */
#if defined(ZCL_TESTING)
size_t lab_cases_test_parse_count(void);
#endif
struct lab_case_snapshot {
    struct json_value parsed; /* owned parsed document for text; null for array */
    struct json_value file_view;
    const struct json_value *value;
    char *file_text;
};
bool lab_cases_snapshot(const struct zcl_command_request *request,
                        struct lab_case_snapshot *cases, struct zcl_command_reply *reply);

/* Serve the stored receipt for ctx->root when it matches this compiler. */
bool lab_cache_serve(struct lab_ctx *ctx, struct zcl_command_reply *reply);
/* Finish a canonical root and bind it to the effective compiler basename. */
bool lab_root_named(struct lab_ctx *ctx, struct lab_hasher *hasher);
/* Store the receipt built in reply->data and mark it as a fresh result. */
bool lab_publish(struct lab_ctx *ctx, struct zcl_command_reply *reply);

bool lab_attach(struct json_value *d, const char *key, struct json_value *sec,
                bool built);
/* The receipt head through compiler_id, then the deps array (when any), then
 * the compile section. */
bool lab_head(struct json_value *d, const struct lab_ctx *ctx, const char *kind,
              const struct lab_deps *deps, const struct lab_compile *comp);
bool lab_tail(struct json_value *d, const struct lab_compile *comp,
              bool requested, bool applied, size_t findings, const char *first);

/* Run every case of the request's `cases` against a built binary, as lab.test
 * does, without compiling or storing a receipt. */
enum lab_check { LAB_CHECK_RAN, LAB_CHECK_NO_CASES, LAB_CHECK_UNCONFINED, LAB_CHECK_ALLOC };
enum { LAB_FAIL_NAME = 65, LAB_FAIL_DIFF = 1024 };
/* A timed-out case's diff; lab.check reads it back to tell timeout from crash. */
#define LAB_TIMED_OUT_TEXT "timed out after "
struct lab_case_fail {
    char name[LAB_FAIL_NAME];
    char diff[LAB_FAIL_DIFF];
};
/* `fail`, when not NULL, receives the first failing case's name and diff. Only
 * ctx->dirs is read. */
enum lab_check lab_cases_check(const struct zcl_command_request *rq,
                               struct lab_ctx *ctx, const char *binary,
                               uint32_t timeout_ms, uint32_t mem_mb,
                               size_t *passed, size_t *failed,
                               struct lab_case_fail *fail);
enum lab_check lab_cases_check_cases(const struct zcl_command_request *rq,
                                     struct lab_ctx *ctx, const char *binary,
                                     uint32_t timeout_ms, uint32_t mem_mb,
                                     size_t *passed, size_t *failed,
                                     struct lab_case_fail *fail,
                                     const struct json_value *cases);

#endif
