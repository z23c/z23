/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Exact registry-policy gate for the local MCP adapter's z23_run. */

#ifndef ZCL_TOOLS_MCP_POLICY_H
#define ZCL_TOOLS_MCP_POLICY_H

#include "kernel/command_registry.h"
#include "mcp_rpc.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Decide whether the local adapter may dispatch spec with input.
 *
 * A read runs unless its risk is wallet or core recovery or its authority is
 * owner; those refusals apply to reads too, so a misclassified leaf is still
 * refused. This is a LOCAL operator adapter, so the remote class (never
 * remote) is deliberately not consulted. A mutating or destructive command is
 * refused when its risk is wallet or core recovery, its authority is owner or
 * its layer is core. Any other mutating command runs only through a
 * confirmation flow its own contract DECLARES: a plan-commit command runs in
 * plan mode until the caller supplies every declared plan_id / plan_token and
 * (when declared) confirm:true; a commit-style call to a leaf that declares
 * neither plan_id nor plan_token, a plan-commit leaf (other than the paired plan
 * stage) that declares no plan_id, plan_token, confirm or mode input, and an
 * idempotency leaf that declares no idempotency_key are all refused with
 * MUTATION_NO_CONFIRMATION_FLOW. An undeclared key never waives a check. The
 * plan stage is a "<stem>.plan" leaf whose "<stem>.commit" partner is a
 * mutation in the same registry (the registry has no stage field);
 * registry may be NULL, which exempts nothing.
 * Refusal strings are static, except detail, which points at spec->path. */
bool mcp_policy_allows(const struct zcl_command_spec *spec,
                       const struct zcl_command_registry *registry,
                       const struct json_value *input,
                       struct mcp_refusal *why);

/* The fleet collaboration writes `z23 mcp serve --fleet-writes` runs without
 * a plan or confirm flow: fleet.board.post, fleet.wiki.write,
 * fleet.bundle.offer and fleet.bundle.fetch. True only for those exact leaves
 * while each stays an app-write mutation outside the owner authority and the
 * core layer, so a reclassified leaf falls back to mcp_policy_allows. Off by
 * default: a launcher that feeds the agent untrusted text keeps the plain
 * policy. */
bool mcp_policy_fleet_write(const struct zcl_command_spec *spec);

/* The input key whose path the --fleet-writes bound covers: "file" for
 * fleet.bundle.offer, "out" for fleet.bundle.fetch, NULL for every other
 * leaf. Keyed on the canonical spec path, never an alias the caller typed. */
const char *mcp_policy_bundle_path_key(const struct zcl_command_spec *spec);

/* That key's value exactly as the leaf reads it (json_get_str), or NULL
 * when the leaf is not a bundle leaf or the value is missing, not a string,
 * not absolute or PATH_MAX bytes or longer. */
const char *mcp_policy_bundle_path(const struct zcl_command_spec *spec,
                                   const struct json_value *input);

/* The path bound on the two fleet bundle writes --fleet-writes admits.
 * Every other leaf passes. For offer and fetch, path is the value from
 * mcp_policy_bundle_path and resolved the caller's resolution of it: for
 * offer its realpath (every link followed, so an inside link that points out
 * resolves outside); for fetch, only when path is absent (lstat, so a
 * dangling link counts as present), the realpath of its parent joined with
 * its leaf; NULL when either does not resolve. Admitted only when both are
 * absolute, root (the served checkout's realpath, NULL without one) is an
 * absolute path other than "/", and resolved is root or lies below it on a
 * path-component boundary with no `.git` component (any letter case) below
 * root. Pure: no
 * filesystem access. A refusal is FLEET_WRITE_PATH_REFUSED; its message,
 * written into the caller's message buffer (a static fallback when it does
 * not fit), names the allowed root or says a checkout is required and points
 * at the command line; detail points at spec->path. */
bool mcp_policy_fleet_write_path(const struct zcl_command_spec *spec,
                                 const char *path, const char *resolved,
                                 const char *root, char *message,
                                 size_t message_cap, struct mcp_refusal *why);

/* The one mutation the dedicated apps_open tool runs without a plan or
 * confirm flow: app.open, while it stays an app-layer app-write mutation
 * outside the owner authority. Named launches use this binary's or the
 * owner's apps.tsv entry and fixed argv. A selected saved image uses the
 * same fixed argv, but app.open must verify the persisted owner adoption or
 * received-trust grant, reject foreign history, and bind the saved version
 * to the requested build record and image. accept_execution requests a run;
 * it cannot create that owner grant. z23_run keeps the plain policy. */
bool mcp_policy_app_open(const struct zcl_command_spec *spec);
/* Dedicated apps_keep only: rechecks persisted copy trust and exact build. */
bool mcp_policy_app_keep(const struct zcl_command_spec *spec);
/* Dedicated apps_adopt only: requests a local, native owner decision. */
bool mcp_policy_app_adopt(const struct zcl_command_spec *spec);
/* Dedicated apps_receive only: requests a local, native owner decision. */
bool mcp_policy_app_receive(const struct zcl_command_spec *spec);
/* Dedicated apps_share only: requests a local, native owner decision. */
bool mcp_policy_app_share(const struct zcl_command_spec *spec);
/* Dedicated kept-name adapter only; generic owner mutations remain refused. */
bool mcp_policy_app_personalize(const struct zcl_command_spec *spec);
/* Dedicated apps_inspect only: zcode.package.bundle.verify while it stays a
 * native local app-layer read. The leaf keeps nothing. */
bool mcp_policy_app_inspect(const struct zcl_command_spec *spec);
/* Dedicated apps_catalog only: path is exactly app.get and input has none of
 * the selection keys name, root, publisher, offer_id, token, plan_id and
 * confirm (a missing input counts as none). datadir is not a selection key.
 * That is the catalog list. The leaf's list path can still unlink a day-old
 * private .app-get staging directory; it does not fetch, receive or trust. */
bool mcp_policy_app_catalog(const struct zcl_command_spec *spec,
                            const struct json_value *input);

/* Dedicated PCN adapters. The mixed-effect job leaf is authorized only for
 * the fixed placement request constructed by the adapter. */
bool mcp_policy_fleet_vitals(const struct zcl_command_spec *spec);
bool mcp_policy_fleet_place(const struct zcl_command_spec *spec);

/* The strictly read-only wrapper appended after the PCN adapters:
 * z23_fleet_link exposes only fleet.link.probe's local loopback floor
 * measurement (mode is hard-coded to loopback; peer, bind, key and action
 * never leave the adapter, and the one caller key is a bounded seconds
 * window). The leaf is catalogued as a mutation because its other
 * suboperations write, so the check pins the exact catalog row the adapter
 * re-tags as a read. */
bool mcp_policy_fleet_link(const struct zcl_command_spec *spec);

/* Strictly read-only wrapper over fleet.link.route. Pins the catalog row:
 * path fleet.link.route, handler zcl_native_handle_fleet_link_route, read
 * effect, read risk, local scope, ops layer, native transport. The adapter
 * does not fill an omitted policy; the leaf keeps onion_only. */
bool mcp_policy_fleet_link_route(const struct zcl_command_spec *spec);

/* True when the leaf can return wallet-private data: it declares the wallet
 * request capability, or it is one of the named amount-bearing leaves that do
 * not (metaverse custody reports, agent grant and spend telemetry, store purchases).
 * mcp_policy_allows refuses such read leaves with READ_REFUSED_WALLET_DATA. */
bool mcp_policy_wallet_data(const struct zcl_command_spec *spec);

/* The wallet-data read leaves `z23 mcp serve --wallet-reads` runs: a runnable
 * read-effect leaf for which mcp_policy_wallet_data holds that is neither
 * wallet-risk, core-recovery nor owner authority. Off by default: wallet data
 * lands in the agent transcript and with its model provider, so only the
 * owner opts in. */
bool mcp_policy_wallet_read(const struct zcl_command_spec *spec);

/* The one owner-authority leaf `z23 mcp serve --hotswap-probe` lets z23_run
 * run: dev.hotswap.probe, while it stays exactly what it is today, a
 * synchronous dev-layer read of read risk under owner authority. Probe is
 * the only owner leaf admitted because it is verify-only: its so_path form
 * seals the module and runs the self-test without any registry commit, and
 * its source forms first build the module under build/ (and the shared dev
 * artifact cache), then take that same path. The match is the whole path:
 * never a prefix, never the dev.hotswap family, never dev.hotswap.apply,
 * which forwards to the resident node. A leaf reclassified away from that
 * shape is no longer this exception and falls back to mcp_policy_allows. */
bool mcp_policy_hotswap_probe(const struct zcl_command_spec *spec);

#ifdef __cplusplus
}
#endif

#endif
