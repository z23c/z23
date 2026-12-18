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

/* Render the zcl.validation_status.v1 history-validation card
 * (`z23 core sync validation`) for a human terminal: one bold headline
 * that only says "complete (100.0% verified)" when the fail-closed
 * predicate agrees, the height and checked rows, and — whenever the
 * walk is short, transactions were skipped for missing undo, or this
 * process tallied undo-missing blocks — the warning row naming exactly
 * those non-zero facts, never more. Machine telemetry (percent_x10,
 * _page descriptors) never appears. Returns bytes written
 * (NUL-terminated, < cap), or 0 when the document is not a validation
 * status report, output is for a machine, or the buffer is short — the
 * caller then prints the canonical JSON. */
size_t zcl_cli_render_validation_status(const struct json_value *root,
                                        const struct zcl_cli_render_env *env,
                                        char *out, size_t cap);

/* Render the zcl.chain_tip.v1 chain-tip card (`z23 core chain tip`) for
 * a human terminal: one bold headline naming the height with the tip's
 * human age (<1s, 45s, 2h, 3d), the full 64-hex block hash wrapped to
 * the terminal width, the difficulty when the document carries one,
 * then the one next command. Machine telemetry (raw unix time, decimal
 * bits, chain-work hex, _page descriptors) never appears. Returns bytes
 * written (NUL-terminated, < cap), or 0 when the document is not a
 * chain-tip report, output is for a machine, or the buffer is short —
 * the caller then prints the canonical JSON. */
size_t zcl_cli_render_chain_tip(const struct json_value *root,
                                const struct zcl_cli_render_env *env,
                                char *out, size_t cap);

/* Render the zcl.wallet_balance.v1 wallet balance card (`z23 core
 * wallet balance`) for a human terminal: bold headline with the total,
 * the transparent / private / encumbered amount rows (encumbered only
 * while it carries value), the wallet sync line and, only when the two
 * transparent sources explicitly disagree, the warning row, then the
 * one next command. Machine telemetry (transparent_source internals,
 * _page descriptors) never appears. Returns bytes written
 * (NUL-terminated, < cap), or 0 when the document is not a balance
 * report, output is for a machine, or the buffer is short - the caller
 * then prints the canonical JSON. */
size_t zcl_cli_render_wallet_balance(const struct json_value *root,
                                     const struct zcl_cli_render_env *env,
                                     char *out, size_t cap);

/* Render the zcl.wallet_status.v1 wallet status card (`z23 core wallet
 * status`) for a human terminal: one bold headline that never says
 * ready while persistence reports corruption, damage or a mismatch,
 * the balance row with its non-zero unconfirmed and immature tails, the
 * honest shielded witness row, the storage health row naming exactly
 * the reported damage, the scan and fee rows, then the one next
 * command. Machine telemetry (raw unix timestamps, _page descriptors)
 * never appears. Returns bytes written (NUL-terminated, < cap), or 0
 * when the document is not a status report, output is for a machine,
 * or the buffer is short - the caller then prints the canonical JSON. */
size_t zcl_cli_render_wallet_status(const struct json_value *root,
                                    const struct zcl_cli_render_env *env,
                                    char *out, size_t cap);

/* Render the zcl.wallet_summary.v1 wallet summary card (`z23 core
 * wallet summary`) for a human terminal: one bold headline that says
 * "balance unavailable" while the balance cannot be trusted, names the
 * wallet readiness with the send-block or lock summary otherwise, the
 * private row (spendable with its non-zero pending, unready and sending
 * tails), the public row (with its non-zero immature tail), the
 * shielded row (state with reconciling-note and key counts), the sync
 * row, and the sanitized send-block reason while the wallet_spend
 * guard refuses, then the one next command. Machine telemetry (raw
 * *_zat integers, pending confirmation internals, _page descriptors)
 * never appears. Returns bytes written (NUL-terminated, < cap), or 0
 * when the document is not a summary report, output is for a machine,
 * or the buffer is short - the caller then prints the canonical JSON. */
size_t zcl_cli_render_wallet_summary(const struct json_value *root,
                                     const struct zcl_cli_render_env *env,
                                     char *out, size_t cap);

/* Render the zcl.wallet_audit.v1 wallet audit card (`z23 core wallet
 * audit`) for a human terminal: one bold headline that only says
 * "clean" when the summary object is present with zero phantom UTXOs,
 * a zero phantom balance and a zero discrepancy, and says "discrepancy
 * detected" for every other shape of evidence, the total row (true
 * total with its public and shielded parts), the counting row, the
 * phantom warning row only while the facts disagree, up to four
 * chain-verified address rows with a "... more" pointer, then the one
 * next command. Machine telemetry (the per-UTXO lists, _page
 * descriptors) never appears. Returns bytes written (NUL-terminated,
 * < cap), or 0 when the document is not an audit report, output is for
 * a machine, or the buffer is short - the caller then prints the
 * canonical JSON. */
size_t zcl_cli_render_wallet_audit(const struct json_value *root,
                                   const struct zcl_cli_render_env *env,
                                   char *out, size_t cap);

/* The wallet-card chain behind zcl_cli_render_core_card(): balance,
 * status, summary, audit -- first matching schema wins. Returns the
 * winner's bytes, or 0 when no wallet shape matches (machine output,
 * wrong schema or a short buffer). */
size_t zcl_cli_render_wallet_card(const struct json_value *root,
                                  const struct zcl_cli_render_env *env,
                                  char *out, size_t cap);

/* Render the zcl.network_status.v1 peer card (`z23 core network status`)
 * for a human terminal: one bold headline with the connection split
 * (peer singular at one connection), the client-protocol row, the
 * node's advertised user agent (subversion as fallback), and the listen
 * row (advertised address, enabled, or off), then the one next command.
 * Machine telemetry (relayfee scientific notation, service bitmasks,
 * _page descriptors) never appears. Returns bytes written
 * (NUL-terminated, < cap), or 0 when the document is not a network
 * status report, output is for a machine, or the buffer is short -- the
 * caller then prints the canonical JSON. */
size_t zcl_cli_render_network_status(const struct json_value *root,
                                     const struct zcl_cli_render_env *env,
                                     char *out, size_t cap);

/* Render the zcl.onion_status.v1 Tor card (`z23 core network onion
 * status`) for a human terminal: one bold headline that says "ready"
 * only when Tor, the onion service and outbound dialing all agree,
 * "disabled" only when nobody asked for Tor, and the bootstrap state
 * otherwise ("degraded" when a readiness bit contradicts a "ready"
 * state, "starting" when the state is empty), the onion address wrapped
 * to the terminal width and never truncated, the routing row while Tor
 * is part of the node's setup, the stream-counter row when present,
 * then the one next command. Machine telemetry (stream semantics, _page
 * descriptors) never appears. Returns bytes written (NUL-terminated,
 * < cap), or 0 when the document is not an onion status report, output
 * is for a machine, or the buffer is short -- the caller then prints the
 * canonical JSON. */
size_t zcl_cli_render_onion_status(const struct json_value *root,
                                   const struct zcl_cli_render_env *env,
                                   char *out, size_t cap);

/* Render the zcl.mempool_status.v1 pending-transaction card (`z23 core
 * chain mempool status`) for a human terminal: one bold headline with
 * the pending count and byte total (empty called out at zero), the
 * activity row folding direct, branch and cleared removals into one
 * eviction count, then the one next command. Machine telemetry (_page
 * descriptors) never appears. Returns bytes written (NUL-terminated,
 * < cap), or 0 when the document is not a mempool status report, output
 * is for a machine, or the buffer is short -- the caller then prints the
 * canonical JSON. */
size_t zcl_cli_render_mempool_status(const struct json_value *root,
                                     const struct zcl_cli_render_env *env,
                                     char *out, size_t cap);

/* Render the zcl.peer_latency.v1 peer latency table (`z23 core network
 * peers latency`) for a human terminal: one bold headline with the peer
 * count and how many carry a measurement, then the aligned table --
 * sanitized address, direction, ping / minimum / average as one-decimal
 * milliseconds, sanitized client -- capped at the row budget with a
 * "... (N more, use --json)" footer, then the one next command. Null,
 * negative or non-finite latencies read "-"; untrusted address and
 * client strings are clipped with an ellipsis so a row never passes the
 * terminal width. Machine telemetry (peer_id, raw version numbers, _page
 * descriptors) never appears. Returns bytes written (NUL-terminated,
 * < cap), or 0 when the document is not a peer latency report, output
 * is for a machine, or the buffer is short -- the caller prints the
 * canonical JSON. */
size_t zcl_cli_render_peer_latency(const struct json_value *root,
                                   const struct zcl_cli_render_env *env,
                                   char *out, size_t cap);

/* The network-room success-card chain: network status, onion status,
 * mempool status, peer latency -- first matching schema wins. Returns
 * the winner's bytes, or 0 when no shape matches. */
size_t zcl_cli_render_net_card(const struct json_value *root,
                               const struct zcl_cli_render_env *env,
                               char *out, size_t cap);

/* The shape-keyed success-card chain behind render_card() in
 * cli_render.c: supply, chain tip, sync status, validation status,
 * blockers, the wallet cards (balance, status, summary, audit) through
 * zcl_cli_render_wallet_card, then the network room (network status,
 * onion status, mempool status, peer latency) through
 * zcl_cli_render_net_card -- first matching schema wins. Returns the
 * winner's bytes, or 0 when no shape matches (machine output, wrong
 * schema or a short buffer). */
size_t zcl_cli_render_core_card(const struct json_value *root,
                                const struct zcl_cli_render_env *env,
                                char *out, size_t cap);

#endif /* ZCL_CLI_RENDER_PRIV_H */
