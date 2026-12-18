/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Produce this node's state offers, and act on the ones it accepts.
 *
 * ZRC-0011 phase 1a, the half that touches the world. config/state_offer_store.h
 * decides; this module supplies the facts the decision needs and carries out
 * what it decides.
 *
 * PRODUCING. A node offers only what it actually holds and can actually serve:
 * an artifact the ROM seed registry has registered under <datadir>/bundles/,
 * whose bundle manifest opens and names a height and a block hash, that is
 * within 576 blocks of this node's own tip (the compiled checkpoint height is
 * exempt from that window — see net/state_offer.h). The offer is signed with the
 * same durable Ed25519 online identity the mesh status lane and the fleet board
 * already sign with — no new key, no new key file, no second identity.
 *
 * That identity is minted ON DEMAND, and only for a node that has something to
 * advertise: the first peer-link tick at which this node holds a bundle it
 * would offer calls vcs_zcode_dht_online_key_load_or_create(), the same call the
 * fleet board makes. Before this, the key existed only if an operator had
 * happened to use the board, so a hosted node that registered and served a
 * half-gigabyte consensus bundle appended NO offer to its handshakes and a
 * stranger could never find it. A node holding no eligible bundle, or with no
 * running file service, still mints nothing and offers nothing.
 *
 * ACTING. When the store chooses an offer, the bytes are fetched through the
 * UNCHANGED ROM-manifest path: the per-chunk SHA3 manifest is fetched and bound
 * to the offer's own chunk root, every chunk is content-verified BEFORE its
 * journal bit is set, the whole file is SHA3-checked before the atomic rename,
 * and the landed file is read-only exactly as an operator-seeded one is. A
 * file already under `<datadir>/bundles` that `rom_fetch_verify_file` accepts
 * for that offer manifest is reused and not downloaded again. A missing file
 * or a failed verify is still fetched. An
 * untrusted history manifest probe is then pinned by the receiver, which
 * verifies every resumed and downloaded chunk before publication. The bound
 * install request is armed through boot_install_bound_bundle_request(), so
 * checkpoint re-derivation, archive authentication and Sapling-root
 * re-derivation happen exactly as they do for operator-seeded evidence. This
 * module adds no verification of its own and removes none.
 *
 * A fetch that fails at any of those checks discards the file, strikes the
 * offering peer in the store, and lets the next offer be chosen. The peer is
 * never address-banned — see config/state_offer_store.h.
 *
 * THREADING. The decision runs on the caller's tick (the peer-link swarm tick);
 * the download runs on ONE worker thread, started at most once, joined at
 * shutdown. A multi-hundred-megabyte transfer must never run on the thread that
 * processes peer messages. */

#ifndef ZCL_CONFIG_STATE_OFFER_SERVICE_H
#define ZCL_CONFIG_STATE_OFFER_SERVICE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef ZCL_TESTING
#include "config/state_offer_link_receive.h"
#endif

struct state_offer_batch_v1;

struct msg_processor;
struct node_db;

/* Register the receive-side sink before connman message workers start. A new
 * manager may be wired only after the previous network workers have joined:
 * shutdown drains borrowed-manager use but leaves the core callback registered.
 * Separate from start() because the processor is built after the datadir. */
void state_offer_service_wire(struct msg_processor *mp);

/* Register the offer provider (send side) and the offer sink (receive side),
 * and record the datadir the fetch will stage into. Safe to call when this node
 * has no identity or no bundle: it then consumes offers without making any. */
void state_offer_service_start(const char *datadir, struct node_db *ndb);
void state_offer_service_shutdown(void);

/* True iff a peer handshaking with this node right now would hear a state
 * offer: this node can sign one AND its cached artifact snapshot holds a bundle
 * that passes the freshness rule at our own tip. The single honest answer to
 * "can a stranger find a state source through me", and the fact
 * `bootstrapstatus` reports. Reads cached state only — never drives the disk
 * scan that opens bundle manifests. */
bool state_offer_service_advertising(void);

/* Advance the consumer. Called from the peer-link tick, so it must stay cheap:
 * it notes the first peer, asks the store for a decision, and starts at most
 * one download thread. It never blocks on IO. */
void state_offer_service_tick(void);

/* Record a verified peer-link offer with its current onion history endpoint
 * when the live peer and published file-service route provide one. */
struct state_offer_v1;
void state_offer_service_record_link(const struct state_offer_v1 *offer, int64_t peer_id);

struct state_offer_restart_hint {
    bool pending;
    int32_t height;
    uint8_t digest[32];
    uint64_t bytes;
    uint64_t request_generation;
};
/* Nonblocking advisory snapshot; the installer remains the authority. */
void state_offer_service_restart_hint(struct state_offer_restart_hint *out);



#ifdef ZCL_TESTING
bool state_offer_service_test_record_enter(void);
void state_offer_service_test_record_leave(void);
void state_offer_service_test_record_offer(const struct state_offer_v1 *offer,
                                           const uint8_t ip[16], uint16_t port, int64_t peer);
void state_offer_service_test_wait_record_stopped(void);
bool state_offer_service_test_arm_landed(const char *landed, const struct state_offer_v1 *offer);
struct state_offer_record;
struct wallet_history_receive_result;
bool state_offer_service_test_history_fetch(const struct state_offer_record *target,
    const char *parent, struct wallet_history_receive_result *out);
bool state_offer_service_test_arm_bound(const char *landed, const struct state_offer_v1 *offer,
    const char *parent, const struct wallet_history_receive_result *history);
void state_offer_service_test_clear_restart_hint(void);
struct rom_fetch_manifest;
bool state_offer_service_test_reuse_landed(const char *out_dir, const struct rom_fetch_manifest *m,
    char *landed, size_t cap);
/* Replace the bundle-manifest reader (default NULL: the real
 * consensus_state_artifact_evidence_open path) so a test can drive the
 * manifest cache with cheap fixture files. Same contract as the real reader:
 * fill height, block hash, receipt id; false means "does not open". */
typedef bool (*state_offer_service_test_reader_fn)(const char *path,
                                                   int32_t *out_height,
                                                   uint8_t out_block_hash[32],
                                                   uint8_t out_receipt_id[32]);
void state_offer_service_test_set_manifest_reader(
    state_offer_service_test_reader_fn fn);
/* How many times the snapshot refresh went to open a bundle manifest (cache
 * misses, including failed opens) since the process started. */
uint32_t state_offer_service_test_manifest_opens(void);
/* Make the snapshot look older than SOSVC_SNAPSHOT_TTL_S. */
void state_offer_service_test_expire_ttl(void);
/* The send-site provider's body with an injected tip: composes offers from the
 * current snapshot and must never open a bundle. */
uint32_t state_offer_service_test_provide(struct state_offer_batch_v1 *out,
                                          int32_t tip);
/* Rebuild the cached artifact snapshot on the next provider call. */
void state_offer_service_test_invalidate(void);
/* Pretend this node holds one registered bundle at `bundle_height`, so the
 * "do we hold something worth advertising" rule can be driven without a
 * datadir full of half-gigabyte artifacts. */
void state_offer_service_test_hold_artifact(int32_t bundle_height);
/* Run the mint-if-we-hold-something decision against an injected tip. */
void state_offer_service_test_ensure_identity(int32_t tip);
void state_offer_service_test_tick_identity(int32_t tip);
bool state_offer_service_test_refresh_running(void);
void state_offer_service_test_wait_refresh(void);
/* True iff this node can sign an offer right now. */
bool state_offer_service_test_have_identity(void);
/* How many times the "offerable bundle, no online identity" WARN was emitted. */
uint32_t state_offer_service_test_identity_gap_warns(void);
/* Force the disk-backed artifact snapshot rebuild (the real
 * rom_seed_list()->open()->manifest-read path this file uses to decide what
 * to offer, not the injected `test_hold_artifact` shortcut) and return how
 * many artifacts it found offerable. `state_offer_service_start` must have
 * been called first so g_datadir is set. */
uint32_t state_offer_service_test_refresh_and_count(void);
/* Compose the absolute path this file resolves for a registered artifact's
 * catalog filename (rom_seed's stored `a->filename`), WITHOUT touching disk
 * or the snapshot — the exact function `sosvc_refresh_snapshot_locked` calls
 * to open the bundle manifest. Returns false only on truncation. Lets a test
 * pin the composed path against both the bare-basename and
 * "bundles/<name>" catalog shapes without needing a semantically valid
 * bundle on disk. `state_offer_service_start` must have been called first so
 * g_datadir is set. */
bool state_offer_service_test_compose_path(const char *filename, char *out,
                                           size_t out_sz);
/* Exercise the worker-to-tick fetch-completion handoff without performing a
 * network fetch. These access the same state used by the production worker and
 * tick so ThreadSanitizer can qualify the handoff itself. */
void state_offer_service_test_set_fetch_running(bool running);
bool state_offer_service_test_fetch_running(void);
/* True iff the production fetch-running object has atomic boolean type. */
/* Set the completed-install gate for a service tick fixture. */
void state_offer_service_test_set_staged(bool staged);
/* The local need the tick feeds the store (marker, refold, height). */
struct state_offer_need;
void state_offer_service_test_local_need(struct state_offer_need *need);
bool state_offer_service_test_fetch_running_is_atomic(void);
/* The bundle step the fetch worker runs before history. A transfer hook
 * stands in for the IP or link download; NULL keeps the real network. */
typedef enum sol_receive_result (*state_offer_service_test_transfer_fn)(void);
void state_offer_service_test_set_transfer_hooks(
    state_offer_service_test_transfer_fn ip,
    state_offer_service_test_transfer_fn link);
enum sol_receive_result state_offer_service_test_fetch_bundle(
    const struct state_offer_record *target, char *landed, size_t cap);
#endif

#endif /* ZCL_CONFIG_STATE_OFFER_SERVICE_H */
