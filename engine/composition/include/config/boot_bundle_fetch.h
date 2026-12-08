/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * boot_bundle_fetch — THE WELD (instant-on install linchpin).
 *
 * On a fresh, stateless boot with NO local bundle and NO sovereign-install
 * marker, swarm-download the content-verified consensus-state checkpoint bundle
 * (chunk-SHA3-verified, net/rom_fetch.h) into <datadir>/bundles/ so the already
 * wired boot_autodetect_consensus_bundle (engine/composition/src/boot_auto_install_bundle.c)
 * installs it under its EXISTING fail-closed guards — the CHECKPOINT_ROM /
 * CHECKPOINT_CONTENT authority that binds the installed state to the compiled
 * get_sha3_utxo_checkpoint(). A fresh node then starts AT the checkpoint on full
 * validated UTXO/anchor/nullifier state and only folds the small remainder.
 *
 * This module downloads and verifies BYTES; it NEVER installs, activates, or
 * validates consensus state. The download is content-verified against a
 * committed manifest (per-chunk SHA3 when the seeder serves one, whole-file
 * SHA3 otherwise), and the install path is the SOLE sovereignty gate:
 *   - a byte-mismatch fails the content proof here → nothing lands → no install;
 *   - a landed-but-non-checkpoint artifact is REFUSED by the installer's
 *     CHECKPOINT_ROM authority (and marked <name>.failed → normal boot).
 * Neither guard is weakened by anything here.
 *
 * Default-on for a fresh datadir; opt out with -nofilesync or the environment
 * variable ZCL_NO_BUNDLE_FETCH=1. Best-effort + fail-open: an absent manifest
 * commitment, no reachable seeder, or a failed download leaves boot on its
 * unchanged path (P2P IBD / the operator bundle remain the fallback).
 */

#ifndef ZCL_CONFIG_BOOT_BUNDLE_FETCH_H
#define ZCL_CONFIG_BOOT_BUNDLE_FETCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct app_context;
struct rom_fetch_manifest;
struct rom_fetch_peer;

/* ── Peer-discovered seeds (no operator flag, no compiled host list) ──────
 *
 * Seed sources: operator flags (-fileservice=, -connect=, -addnode=), a compiled
 * clearnet list that is deliberately empty (config/bundle_fetch_seeds.h), and
 * the cached endpoints below.
 *
 * A node running its file service advertises its port to every ZCL23 peer via
 * the "zfileaddr" P2P message:
 *   send    core/modules/net/src/msg_version.c   (after the ZCL23 handshake)
 *   handle  core/modules/net/src/msgprocessor.c  handle_zfileaddr
 *   store   engine/composition/src/boot_msg_callbacks.c boot_save_file_service
 *           -> db_file_service_save, table file_services
 *           (ip[16], port, p2p_port, last_seen, is_zcl23)
 *   read    db_file_service_recent()
 * Ports differ per node, so the port travels in the message.
 *
 * Cached endpoints are an additional, lowest-precedence source for
 * bbf_assemble_seeds; operator-named seeds keep their slots and precedence.
 *
 * A peer-discovered seed is an address, not an authority. It takes the same
 * path as an -fileservice= seed: same transport MAC, per-chunk SHA3,
 * whole-file SHA3 against the committed manifest, and the
 * CHECKPOINT_ROM/CHECKPOINT_CONTENT install gate binding the result to the
 * compiled checkpoint. */

/* One cached peer file-service endpoint offered as a candidate seed. */
struct boot_bundle_peer_seed {
    char     host[64];   /* numeric address text; never a .onion (see below) */
    /* The port the peer itself advertised in its zfileaddr message; never
     * defaulted to FS_PORT. ZERO means "this peer never advertised a file service" and is the
     * not-a-seed case bbf_assemble_seeds filters out. */
    uint16_t port;
};

/* Provider seam: fill `out` (capacity `max`) with handshaked peers and return
 * how many were written. MUST be pure and IO-free — bbf_assemble_seeds (and
 * therefore boot_bundle_fetch_seed_count) is documented pure, so the disk read
 * happens once in boot_bundle_fetch_arm_peer_seeds(), not per call. */
typedef size_t (*boot_bundle_peer_source_fn)(void *ctx,
                                             struct boot_bundle_peer_seed *out,
                                             size_t max);

/* Register (fn == NULL clears) the provider bbf_assemble_seeds consults last.
 * Process-global, like the rest of the boot seams. */
void boot_bundle_fetch_set_peer_source(boot_bundle_peer_source_fn fn,
                                       void *ctx);

/* Production arming: read the file_services table ONCE via
 * db_file_service_recent() (most-recently-seen first), keep the usable rows in
 * a small static table, and register the pure provider over it. Safe and
 * silent when `ndb` is NULL/closed or the table is empty. Never fails boot. Call before boot_bundle_fetch_maybe(). */
struct node_db;
void boot_bundle_fetch_arm_peer_seeds(struct node_db *ndb);

/* Drop the armed table and unregister the provider (tests, shutdown). */
void boot_bundle_fetch_disarm_peer_seeds(void);

/* How many peer-discovered seeds are currently armed. Introspection + tests. */
size_t boot_bundle_fetch_armed_peer_seed_count(void);

typedef bool (*bbf_directory_fetch_fn)(const char *peer_addr, uint16_t port,
                                       char *buf, size_t cap);

/* Same shape as rom_fetch_get_manifest — the per-chunk ("RMF") manifest
 * pre-flight, seam-typed so the bounded fan-out that runs it can be driven
 * without a network. */
typedef bool (*bbf_manifest_fetch_fn)(const char *peer_addr, uint16_t port,
                                      const uint8_t chunk_root[32],
                                      uint8_t (*out_chunk_sha3)[32],
                                      uint32_t out_cap,
                                      uint32_t *out_num_chunks);

/* Gate: true iff the instant-on bundle fetch should run for `datadir` under
 * `ctx`. False when: datadir is empty; the caller opted out (-nofilesync via
 * ctx->no_file_sync, or ZCL_NO_BUNDLE_FETCH set in the environment); the
 * sovereign-install marker is already present (never re-fetch over sovereign
 * state); or a *.sqlite bundle is already staged under <datadir>/bundles/ (the
 * autodetect will install it — no download needed). `ctx` may be NULL. */
bool boot_bundle_fetch_should_run(const char *datadir,
                                  const struct app_context *ctx);

/* Parse a ROM /directory.json body ({"artifacts":[{digest,whole_sha3,size,
 * chunk_size,chunks},...]}) and pick the consensus-state bundle manifest: the
 * LARGEST manifest-sane artifact (the complete-state bundle is the big one).
 * directory.json entries carry no filename, so `out->filename` is assigned a
 * canonical, classifiable name (consensus-state-bundle-<checkpoint_height>
 * .sqlite) that both boot_autodetect_consensus_bundle and the installer's
 * classify step accept. Returns true iff a usable manifest was picked. Pure —
 * no IO, no network. */
bool boot_bundle_pick_manifest(const char *directory_json,
                               struct rom_fetch_manifest *out);

/* Parse a ROM /directory.json body and pick the header-chain seed manifest: the
 * ROM_ARTIFACT_HEADER_SEED-kinded entry (selected by kind ONLY, never by size —
 * a legacy directory that emits no kind cannot advertise a header seed).
 * directory.json entries carry no filename, so `out->filename` is assigned the
 * canonical "block_index.bin" that rom_seed_classify (serve + re-seed) and the
 * flat loader (boot_header_seed_import) accept. Returns true iff a usable
 * header-seed manifest was picked. Pure — no IO, no network. */
bool boot_bundle_pick_header_seed_manifest(const char *directory_json,
                                           struct rom_fetch_manifest *out);

/* Download the committed bundle `m` from the file-service `peers` (npeers>=1)
 * into <datadir>/bundles/, content-verified. Prefers the per-chunk-verified
 * swarm path (rom_fetch_download_verified_parallel) when a reachable seeder
 * serves the artifact's per-chunk manifest, falling back to the whole-file-only
 * multi-seeder path (rom_fetch_download_parallel) for a legacy seeder — both
 * verify the bytes against `m` before the atomic rename. Returns true iff a
 * verified bundle landed at <datadir>/bundles/<m->filename>. Installs nothing.
 * On any content/transport failure returns false, leaving no *.sqlite (a .part
 * may remain for a later resume). */
bool boot_bundle_fetch_download(const char *datadir,
                                const struct rom_fetch_peer *peers,
                                size_t npeers,
                                const struct rom_fetch_manifest *m);

/* The warm-boot rom_seed registration of an already-landed bundle runs on a
 * tracked background thread. Block until every such registration finished
 * (tests; shutdown reaps the thread through thread_registry_join_all). */
void boot_bundle_fetch_reseed_wait(void);
/* Test latch: while held the background registration waits, so a test can
 * observe that the boot call returned first and nothing is served yet. */
void boot_bundle_fetch_reseed_test_hold(bool hold);

/* Free space the bundles directory must hold beyond the artifact itself before
 * a download starts (filesystem slack, the verified-resume journal). */
#define BOOT_BUNDLE_FETCH_DISK_MARGIN_BYTES (256ull * 1024u * 1024u)

/* The production entry point wired into boot_select_state_source (before the
 * autodetect+install). Runs boot_bundle_fetch_should_run; assembles the
 * file-service seed set from ctx (ctx->file_service_peer, which may carry a
 * host[:port], plus the hardcoded clearnet file-service seeds unless
 * ctx->connect_only); then obtains the manifest commitment. It prefers a LOCAL
 * <datadir>/bundles/directory.json (an operator hint, or one a prior discovery
 * persisted); when that is absent — the truly fresh node — it DISCOVERS the
 * manifest(s) from the seed set over the file-service "RLS" wire, drops every
 * candidate whose bundle name already carries a .failed marker, and RANKS the
 * rest: a height naming a commitment this binary bakes in (keystone or rung)
 * first, newest of those first; any other advertised height is an untrusted
 * claim, so there agreement among more seeds wins before height; an explicit
 * -fileservice seed breaks a tie. A lone candidate is never refused (the export
 * is not cross-node byte-deterministic; quorum is a bandwidth-DoS guard, not a
 * trust source — trust binds at install). It persists the winner as the local
 * hint, then downloads in rank order with bounded fallback on a miss. Before
 * any .part is opened the bundles directory must have the artifact size plus
 * BOOT_BUNDLE_FETCH_DISK_MARGIN_BYTES free (less any partial already there);
 * short, nothing starts and the WARN names the free and needed bytes. The big
 * bytes are always swarmed + content-verified against the committed manifest,
 * and the install path binds the result to the compiled checkpoint.
 * Best-effort: any miss returns false and boot proceeds unchanged (P2P IBD).
 * Returns true iff a verified bundle landed this boot.
 *
 * `ms` is the header index the boot ladder already loaded (NULL when the
 * caller has none). The header-chain seed is wanted only when
 * boot_header_seed_index_verdict (config/boot_header_seed_import.h) allows it:
 * a fresh datadir, or a root block_index.bin that is a replaceable stub. With
 * `ms` NULL a present root block_index.bin keeps the seed unwanted. */
struct main_state;
bool boot_bundle_fetch_maybe(const char *datadir, const struct app_context *ctx,
                             const struct main_state *ms);

/* Forget a poisoned discovery hint. Called ONLY when the installer refused the
 * staged bundle `filename` (a bare name under <datadir>/bundles/) for a genuine
 * content or authority reason and its .failed marker was written. Removes
 * <datadir>/bundles/directory.json iff the consensus bundle it names is
 * exactly `filename`, so the next boot re-discovers (and skips the .failed
 * bundle) instead of trusting the hint forever. Touches no other file; an
 * operator hint naming another bundle stays. Returns true iff it removed. */
bool boot_bundle_fetch_forget_hint(const char *datadir, const char *filename);

/* How many file-service seeds `ctx` assembles to (the exact set
 * boot_bundle_fetch_maybe would use). ZERO means the fetch is structurally OFF
 * — nothing was ever contacted — which the no_state_source blocker must report
 * as `seeds_empty`, NOT as `no_seed` (seeds contacted, none served a usable
 * manifest). Pure: no IO, no network, no side effects. `ctx` may be NULL. */
size_t boot_bundle_fetch_seed_count(const struct app_context *ctx);

/* See CLAUDE.md "Adding state introspection". Reentrant-safe. SELECT-only
 * peek at the last discovery outcome bbf_discover_from_peers() persisted:
 * "reached" | "degraded_single_seed" | "no_quorum_fell_open_to_ibd", plus
 * how many seeds were assembled vs. actually responded with a directory
 * listing. `key` is unused (NULL-safe). */
struct json_value;
bool boot_bundle_fetch_discovery_dump_state_json(struct json_value *out,
                                                 const char *key);

#ifdef ZCL_TESTING
/* Arm ONE synthetic cached peer endpoint
 * (engine/composition/src/boot_bundle_fetch_peer_seeds.c) so a test can drive the
 * "advertised ⇒ offered / did not advertise ⇒ not offered" decision without a
 * network or a node_db. Deliberately does NOT pre-filter on port != 0 — that
 * filter is bbf_assemble_seeds's job and is what the test is checking. */
void boot_bundle_fetch_arm_peer_seed_for_test(const char *host, uint16_t port);
/* Test surface (implemented in engine/composition/src/boot_bundle_fetch.c). */
bool boot_bundle_manifest_facts_ok_for_test(const struct rom_fetch_manifest *m);
/* The header-chain seed gate boot_bundle_fetch_maybe consults. */
bool boot_bundle_header_seed_needed_for_test(const char *datadir,
                                             const struct app_context *ctx,
                                             const struct main_state *ms);
int  boot_bundle_quorum_pick_for_test(const int64_t *heights, const int *counts,
                                      const bool *has_explicit, size_t ncand);
size_t boot_bundle_probe_directories_for_test(
    const struct rom_fetch_peer *peers, size_t np, char *bodies,
    size_t stride, bool *responded, bbf_directory_fetch_fn fetch);
bool boot_bundle_probe_manifest_for_test(
    const struct rom_fetch_peer *peers, size_t np,
    const uint8_t chunk_root[32], uint32_t want_chunks,
    uint8_t (*out_chunk_sha3)[32], uint32_t out_cap,
    uint32_t *out_num_chunks, bbf_manifest_fetch_fn fetch);
/* Free-space reader consulted before a download starts (NULL restores
 * platform_disk_space_available). */
typedef bool (*bbf_disk_space_fn)(const char *path, uint64_t *available);
void boot_bundle_fetch_set_disk_space_reader_for_test(bbf_disk_space_fn fn);
/* RLS directory fetch used by discovery (NULL restores
 * rom_fetch_get_directory), so a test can make each seed list its own
 * artifact while one loopback server serves the chunks. */
void boot_bundle_fetch_set_directory_fetch_for_test(bbf_directory_fetch_fn fn);
#if !defined(_WIN32)
/* Drive boot_auto_install_bundle.c's post-attempt handling of an autodetected
 * bundle `bundle_path` that did NOT install, with a synthetic installer
 * result, without running the installer. */
struct consensus_state_install_runtime_result;
void boot_auto_install_refusal_for_test(
    const char *datadir, const char *bundle_path,
    const struct consensus_state_install_runtime_result *rr);
/* Drive boot_auto_install_bundle.c's rung-window boot pre-arm decision (a
 * staged rung bundle on the window route whose window is not durably stored
 * arms the 28-header walk) without running the rest of boot_select_state_source. */
void boot_auto_install_prearm_rung_window_for_test(const char *datadir);
#endif
#endif

#endif /* ZCL_CONFIG_BOOT_BUNDLE_FETCH_H */
