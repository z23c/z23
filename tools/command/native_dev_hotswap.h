/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Native Tier-1 hot-swap command glue. The resident activation path is kept
 * separate from the CLI probe so release builds link only a contained stub.
 *
 * dev.hotswap.probe and dev.hotswap.apply are hard-contained until a
 * disposable probe worker, pre-load ELF admission, immutable artifacts, and
 * the complete source/proof/rollback transaction exist. This file declares
 * the resident typed-refusal RPC registration; CLI handlers are declared in
 * command/native_command.h under ZCL_DEV_BUILD. */

#ifndef ZCL_TOOLS_NATIVE_DEV_HOTSWAP_H
#define ZCL_TOOLS_NATIVE_DEV_HOTSWAP_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct rpc_table;
struct hotswap_publish_hooks;
struct zcl_hotswap_service_report;
struct json_value;
struct zcl_command_reply;
struct zcl_devloop_hotswap_build_receipt;
struct zcl_devloop_process_result;

/* Register the resident-node RPC method `dev_hotswap_native` on `table`.
 * DEV-ONLY, and a successful no-op on a release build or a non-dev-lane
 * datadir (returns true without registering).
 * Called once at boot from engine/composition/src/boot_services.c. Returns false only if a
 * required registration could not be completed. */
bool register_dev_native_hotswap_rpc(struct rpc_table *table,
                                     const char *datadir, int rpc_port);

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
/* Fill `out` with THE canonical publish hooks for the command registry in this
 * process: the all-or-nothing batch commit, the probe-before-publish dispatch
 * (public spec lookup + input validation + declared-output-schema check), and
 * optionally the retired-snapshot quiesce poll that gates dlclose.
 *
 * `with_quiesce` is false for a one-shot CLI (nothing to reclaim; the process
 * exits) and true in the resident node. Shared by the resident RPC, the CLI
 * `dev hotswap probe`, the ZCL_HOTSWAP_PRELOAD path in native_command.c, and
 * the parallel test harness's module mode, so exactly one implementation of
 * "how a candidate is validated and published" exists. These hooks perform no
 * dynamic loading; a release build (neither macro) links none of them. */
void zcl_native_hotswap_publish_hooks(struct hotswap_publish_hooks *out,
                                      bool with_quiesce);

/* Release the thread-local buffer registry_probe_cb retains for the activation
 * receipt. The dev RPC path clears it as part of rendering the receipt; a
 * caller that does not render one (the test harness) calls this instead. */
void zcl_native_hotswap_probe_rendered_clear(void);

/* `dev hotswap probe` input rule: exactly one of `so_path` (absolute) and
 * `source_tu` (repo-relative). `source` is replacement bytes for the TU that
 * `source_tu` names; `edits` is the change that makes them, an array of
 * {find, replace[, line]} objects in bound (tools/command/source_edits.h),
 * each find exactly once where it was asked for. Either
 * rides only with `source_tu`, never both together: alone, beside so_path,
 * or with each other, they are refused naming source_tu. Returns true with
 * the out-pointers set (one of so_path and source_tu NULL; source and edits
 * NULL unless given); otherwise fills `reply` with HOTSWAP_BAD_INPUT and
 * returns false. */
bool zcl_native_hotswap_probe_select(const struct json_value *input,
                                     const char **so_path,
                                     const char **source_tu,
                                     const char **source,
                                     const struct json_value **edits,
                                     struct zcl_command_reply *reply);

/* Compose the bytes `edits` make of `source_tu` under checkout `root`: the
 * checkout's bytes with the edits applied in order, each find exactly once.
 * On success `*text` holds them (the caller frees) and `*text_len` their
 * length, the bytes `source` would have carried. On failure `reply` is
 * HOTSWAP_BAD_INPUT at stage `edits`, its facts naming the edit at fault,
 * how its find occurred and on which lines, and the digest of the bytes it
 * was looked for in. */
bool zcl_native_hotswap_edits_compose_at(
    const char *root, const char *source_tu, const struct json_value *edits,
    char **text, size_t *text_len, struct zcl_command_reply *reply);

/* Build `source_tu` under checkout `root` into a module, from the checkout's
 * own bytes or, when `source` is given, from those bytes materialized under
 * the build scratch (never written into the checkout). On failure `reply` is
 * a typed refusal at stage `build` whose data carries the builder's reason,
 * the compiler's captured output and its diagnostics as rows; nothing is
 * published. The refusal's facts are composed to the default contract. */
bool zcl_native_hotswap_build_source(
    const char *root, const char *source_tu, const char *source,
    struct zcl_devloop_hotswap_build_receipt *receipt,
    struct zcl_command_reply *reply);

/* As zcl_native_hotswap_build_source, with the refusal's facts composed to
 * the reply's contract as the request was given it: `budget_bytes`, or the
 * default when 0. The registry lowers a failed reply's contract to the
 * caller's budget, and facts composed to the default alone would then be
 * refused as over budget, with none of them delivered. */
bool zcl_native_hotswap_build_source_within(
    const char *root, const char *source_tu, const char *source,
    struct zcl_devloop_hotswap_build_receipt *receipt,
    struct zcl_command_reply *reply, size_t budget_bytes);

/* What a refused build says, composed from a compiler result of the
 * caller's: the error block, then the facts composed to `budget_bytes` (the
 * default when 0) exactly as the build refusal composes them. For a harness
 * that holds a compiler result of its own; a composition that fails attaches
 * no failure_facts and says so on stderr. */
void zcl_native_hotswap_build_refusal_reply(
    struct zcl_command_reply *reply, const char *source_tu,
    const char *built_from, const char *source_sha256, const char *why,
    const struct zcl_devloop_process_result *process, const char *text,
    size_t text_len, size_t budget_bytes);

/* The least of the compiler's output a refused build keeps beside its rows,
 * as whole lines (the first line ending past this many bytes) whenever the
 * compiler wrote that much: the facts reserve what those lines cost, as the
 * writer emits them, before any row is taken, so the first diagnostic reaches
 * the agent in the compiler's own words whatever the rows took. A contract
 * value, pinned by tests. */
#define HOTSWAP_OUTPUT_FLOOR 256u

/* What a refused reply's envelope holds besides its facts and the error
 * block's own strings, as a bound: the envelope's keys and widest timing
 * integers (about 300 bytes with canonical_path), the error block's keys
 * and literals (about 230 with effect_outcome), the authority block (about
 * 340: a 40-byte session evidence string escaped six ways) and the one
 * describe entry the registry adds to a refusal with no next of its own
 * (about 140). The probe's budget test measures the real envelope without
 * the facts and their key: 762 bytes for an exempt local operator, 1018
 * with a bounded session's evidence at its widest. 1024 holds both, and the
 * test keeps it so. */
#define BUILD_ENVELOPE_RESERVE 1024u

/* Attach a built module's identity and cost to a reply: built_from (the
 * checkout path, or "<inline>" for replacement bytes), source_sha256,
 * artifact_path, the per-phase timings and cache hits, and one next action,
 * dev.hotswap.apply of that artifact. The identity half of the probe reply;
 * the probe itself is dev-only. */
void zcl_native_hotswap_build_reply_attach(
    struct zcl_command_reply *reply, const char *source_tu,
    const char *source,
    const struct zcl_devloop_hotswap_build_receipt *receipt);

#endif /* ZCL_DEV_BUILD || ZCL_TESTING */

#ifdef ZCL_DEV_BUILD
/* Build `source_tu` under checkout `root`, then verify-only probe the module
 * it produced through the same path as the `so_path` form. The seam the
 * handler uses; `root` is a parameter so a fixture checkout can stand in.
 * `budget_bytes` is the reply's contract as the request was given it. */
void zcl_native_hotswap_probe_source_at(const char *root,
                                        const char *source_tu,
                                        const char *source,
                                        struct zcl_command_reply *reply,
                                        size_t budget_bytes);
#endif /* ZCL_DEV_BUILD */

/* Verify one pure service module from an already-open image descriptor inside
 * an already-confined disposable process (the clean-zygote reflex runner's
 * child). Never activates a generation, never resolves a pathname, never
 * reaches RPC/network/storage. `loaded` runs after mapping and before any
 * candidate function. Non-dev builds return false without loading code,
 * preserving the release/test containment boundary. */
bool zcl_native_hotswap_service_probe_fd(
    int image_fd, bool (*loaded)(void *ctx, char *why, size_t why_sz),
    void *loaded_ctx,
    struct zcl_hotswap_service_report *report);

#ifdef __cplusplus
}
#endif

#endif /* ZCL_TOOLS_NATIVE_DEV_HOTSWAP_H */
