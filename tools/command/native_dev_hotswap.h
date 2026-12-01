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
 * `source_tu` names and rides only with it: alone, or beside so_path, it is
 * refused naming source_tu. Returns true with the out-pointers set (one of
 * so_path and source_tu NULL, source NULL unless given); otherwise fills
 * `reply` with HOTSWAP_BAD_INPUT and returns false. */
bool zcl_native_hotswap_probe_select(const struct json_value *input,
                                     const char **so_path,
                                     const char **source_tu,
                                     const char **source,
                                     struct zcl_command_reply *reply);

/* Build `source_tu` under checkout `root` into a module, from the checkout's
 * own bytes or, when `source` is given, from those bytes materialized under
 * the build scratch (never written into the checkout). On failure `reply` is
 * a typed refusal at stage `build` whose data carries the builder's reason
 * and the compiler's captured output; nothing is published. */
bool zcl_native_hotswap_build_source(
    const char *root, const char *source_tu, const char *source,
    struct zcl_devloop_hotswap_build_receipt *receipt,
    struct zcl_command_reply *reply);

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
 * handler uses; `root` is a parameter so a fixture checkout can stand in. */
void zcl_native_hotswap_probe_source_at(const char *root,
                                        const char *source_tu,
                                        const char *source,
                                        struct zcl_command_reply *reply);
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
