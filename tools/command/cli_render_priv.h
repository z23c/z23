/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render_priv — declarations shared between the cli_render dispatch
 * core (cli_render.c) and the terminal card modules split out of it.
 * Not for code outside tools/command/: the public face of the
 * presentation layer stays cli_render.h.
 */

#ifndef ZCL_CLI_RENDER_PRIV_H
#define ZCL_CLI_RENDER_PRIV_H

#include <stddef.h>

struct json_value;
struct zcl_cli_render_env;

/* Render the zcl.chain_supply.v1 monetary balance sheet (`z23 supply`,
 * `z23 core chain supply`) for a human terminal: header with conservation
 * badge, bestblock / sapling root lines, the exact-zatoshi account table
 * and, when the document carries one, the Provenance Audit section from
 * --audit_blocks=true. Returns bytes written (NUL-terminated, < cap), or 0
 * when the document is not a supply report, output is for a machine, or
 * the buffer is short — the caller then prints the canonical JSON. */
size_t zcl_cli_render_supply(const struct json_value *root,
                             const struct zcl_cli_render_env *env,
                             char *out, size_t cap);

/* Render the zcl.blockers.v1 blocker registry (`z23 core sync blockers`)
 * for a human terminal: bold headline with the core/optional partition,
 * up to eight blocker rows with class and human age, each reason wrapped
 * and sanitized to pure ASCII, then the one next command. Returns bytes
 * written (NUL-terminated, < cap), or 0 when the document is not a
 * blockers report, output is for a machine, or the buffer is short — the
 * caller then prints the canonical JSON. */
size_t zcl_cli_render_blockers(const struct json_value *root,
                               const struct zcl_cli_render_env *env,
                               char *out, size_t cap);

/* Render the zcl.sync_status.v1 sync phase card (`z23 core sync status`)
 * for a human terminal: one bold plain-English headline (caught up at
 * tip, or the friendly phase), the block-index integrity row with its
 * wrapped reason, the UTXO replay row only while a replay is running,
 * then the one next command. Node telemetry (state_id, raw unix
 * timestamps, _page descriptors) never appears. Returns bytes written
 * (NUL-terminated, < cap), or 0 when the document is not a sync status
 * report, output is for a machine, or the buffer is short — the caller
 * then prints the canonical JSON. */
size_t zcl_cli_render_sync_status(const struct json_value *root,
                                  const struct zcl_cli_render_env *env,
                                  char *out, size_t cap);

#endif /* ZCL_CLI_RENDER_PRIV_H */
