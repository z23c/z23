/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The in-node core of `fleet bundle offer` and `fleet bundle fetch`
 *          — hand one bounded file (a git bundle, 1 B to 5 MiB) to another
 *          Z23 node over the package swarm, with a sha256 the receiver
 *          recomputes. The handlers (native_fleet_bundle_command.c) call
 *          these against the resident store and engine; the tests drive them
 *          against two in-process engines. Nothing here executes the bytes. */

#ifndef ZCL_NATIVE_FLEET_BUNDLE_H
#define ZCL_NATIVE_FLEET_BUNDLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct json_value;
struct vcs_package_store;
struct vcs_swarm_engine;
struct zcl_command_request;
struct zcl_command_reply;

#define ZCL_FLEET_BUNDLE_PEERS_MAX 8u

struct zcl_fleet_bundle_peer_list {
    size_t count;
    const char *raw[ZCL_FLEET_BUNDLE_PEERS_MAX];
    bool is_noise[ZCL_FLEET_BUNDLE_PEERS_MAX];
    uint8_t noise_fp[ZCL_FLEET_BUNDLE_PEERS_MAX][32];
};

/* Resident RPC continuation: the public command always starts a fetch. */
void zcl_native_fleet_bundle_fetch_continue(const struct zcl_command_request *request,
                                            struct zcl_command_reply *reply);
/* Resident-only private RPC: no peer admission or network work. */
void zcl_native_fleet_bundle_fetch_local(const struct zcl_command_request *request,
                                         struct zcl_command_reply *reply);

enum zcl_fleet_bundle_status {
    ZCL_FLEET_BUNDLE_DONE = 0, /* offered / written */
    ZCL_FLEET_BUNDLE_PENDING,  /* fetch started, chunks still arriving */
    ZCL_FLEET_BUNDLE_REFUSED,  /* code + message name the rule */
};

struct zcl_fleet_bundle_outcome {
    enum zcl_fleet_bundle_status status;
    char code[40];     /* REFUSED: the closed refusal code */
    char message[240]; /* REFUSED: the explanation */
    bool retryable;
    bool mutated;
    uint8_t root[32];
    uint8_t sha256[32];
    uint64_t size;
    size_t announced;        /* offer: frames queued for this root; not delivery */
    uint32_t present_chunks; /* fetch PENDING: progress */
    uint32_t total_chunks;
};

/* Put `path` (absolute, regular, 1 B..5 MiB) into `store` pinned and never
 * evicting, and queue its ANNOUNCE on `engine` (NULL: no announce). */
enum zcl_fleet_bundle_status zcl_fleet_bundle_offer(
    struct vcs_package_store *store, struct vcs_swarm_engine *engine,
    const char *path, struct zcl_fleet_bundle_outcome *out);

enum zcl_fleet_bundle_status zcl_fleet_bundle_offer_checked(
    struct vcs_package_store *store, struct vcs_swarm_engine *engine,
    const char *path, const uint8_t *expected, struct zcl_fleet_bundle_outcome *out);
void zcl_native_fleet_bundle_offer_checked(const char *file, const char *sha256,
                                           struct zcl_command_reply *reply);

struct zcl_fleet_bundle_fetch_args {
    uint8_t root[32];
    uint8_t sha256[32];
    uint64_t size;
    const char *out_path; /* absolute; must not exist */
    int64_t day;
    uint64_t now;
    /* Swarm handles of the peer(s) the caller named (--peer). Non-empty:
     * the download is bound to them, so it does not wait for an ANNOUNCE
     * (a session whose 64-root announce inventory is full never announces
     * a newer offer). Empty: ordinary discovery by ANNOUNCE. */
    const uint64_t *providers;
    size_t provider_count;
    bool providers_required; /* fail closed (NO_NOISE_PEER) when provider_count == 0 */
    bool continuation; /* observe an existing fetch; do not restart failure */
    bool local_only; /* private RPC: refuse a miss without starting network work */
};

/* One non-blocking fetch step: start (idempotent) or continue the swarm
 * download of `root`; once complete, check the shape and size, recompute
 * sha256, and only on a match create out_path (0600, exclusive). A mismatch
 * writes nothing. */
enum zcl_fleet_bundle_status zcl_fleet_bundle_fetch_step(
    struct vcs_package_store *store, struct vcs_swarm_engine *engine,
    const struct zcl_fleet_bundle_fetch_args *args,
    struct zcl_fleet_bundle_outcome *out);

/* Write bytes that arrived inside a board bundle post, not from the swarm.
 * The same size and sha256 checks as a fetched bundle, and the same
 * exclusive mode-0600 create; a mismatch writes nothing. The root is the
 * one the caller named: an inline copy is identified by its sha256. */
enum zcl_fleet_bundle_status zcl_fleet_bundle_write_inline(
    const struct zcl_fleet_bundle_fetch_args *args, const uint8_t *bytes,
    size_t len, struct zcl_fleet_bundle_outcome *out);

/* A v3 onion endpoint only: 56 base32 characters + ".onion" with an
 * optional ":port". An IP literal or a clearnet name is false. */
bool zcl_fleet_bundle_peer_is_onion(const char *peer);

/* A direct Noise/TCP intra-fleet peer identifier: "noise:" followed by 64
 * lowercase hex chars naming the peer's Noise static SHA3-256 fingerprint
 * (matching getpeerinfo's noise_peer_fingerprint_sha3). Writes the 32-byte
 * fingerprint when `out` is non-NULL. IP literals and clearnet names are false. */
bool zcl_fleet_bundle_peer_is_noise(const char *peer, uint8_t out[32]);

/* What the node's getpeerinfo says about the named peer after a fetch
 * timed out. UNKNOWN means the peer list could not be read: never a claim. */
enum zcl_fleet_bundle_peer_state {
    ZCL_FLEET_PEER_UNKNOWN = 0,
    ZCL_FLEET_PEER_ABSENT,    /* read; the named peer is not connected */
    ZCL_FLEET_PEER_CONNECTED, /* read; a connected peer matches */
};

/* True when a getpeerinfo `addr` names the onion host of `peer` (a ":port"
 * on either side is ignored). False unless `peer` is a v3 onion name. */
bool zcl_fleet_bundle_addr_is_peer(const char *peer, const char *addr);

/* Parse optional "peers" JSON array (1..ZCL_FLEET_BUNDLE_PEERS_MAX valid
 * v3 .onion or noise:<64hex> strings, deduplicated). Returns true with
 * out->count == 0 when "peers" is absent; returns false on any malformed
 * type, empty/oversized array, or invalid peer selector (fail closed). */
bool zcl_fleet_bundle_parse_peers(const struct json_value *input,
                                  struct zcl_fleet_bundle_peer_list *out);

/* Append unique swarm handles from `add[0..add_count)` into `bound[0..cap)`.
 * Returns the updated count. */
size_t zcl_fleet_bundle_append_providers(uint64_t *bound, size_t count,
                                         size_t cap, const uint64_t *add,
                                         size_t add_count);

/* Copy a non-empty peer list into `dst["peers"]` as a JSON array. Returns true
 * when list is empty or successfully serialized. */
bool zcl_fleet_bundle_push_peers_json(
    struct json_value *dst, const struct zcl_fleet_bundle_peer_list *list);

/* True when a getpeerinfo `noise_peer_fingerprint_sha3` matches a
 * `noise:<64hex>` peer identifier. False for non-Noise peers. */
bool zcl_fleet_bundle_noise_fp_is_peer(const char *peer,
                                       const char *fingerprint_hex);

/* The FETCH_TIMEOUT message into `out` (cap bytes). peer NULL gives the
 * no-peer text; otherwise the text names the peer by state. False when the
 * message does not fit or an argument is missing. */
bool zcl_fleet_bundle_timeout_message(char *out, size_t cap, const char *peer,
                                      enum zcl_fleet_bundle_peer_state state,
                                      const char *root);

/* The short FETCH_TIMEOUT error.message: one complete sentence that fits the
 * node's 192-byte error field. The full text above goes in failure_facts. */
bool zcl_fleet_bundle_timeout_summary(char *out, size_t cap, const char *peer,
                                      enum zcl_fleet_bundle_peer_state state);

struct zcl_command_reply;

/* Fill a FETCH_TIMEOUT failure: the short error.message and, with a peer,
 * data.failure_facts (peer, detail, and peer_connected/peers_connected when
 * the peer list was read). `count` is the connected-peer count. */
void zcl_native_fleet_bundle_timeout_reply(struct zcl_command_reply *reply,
                                           const char *peer,
                                           enum zcl_fleet_bundle_peer_state state,
                                           size_t count, const char *root);

#endif /* ZCL_NATIVE_FLEET_BUNDLE_H */
