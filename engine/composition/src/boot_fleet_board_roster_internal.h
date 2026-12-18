/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The private contract between the fleet carriage lane
 * (boot_fleet_board_fleet.c) and its roster path
 * (boot_fleet_board_roster.c): carriage between machines the owner sealed
 * onto the fleet roster, with no pairing row. The public description is in
 * config/boot_fleet_board.h. */

#ifndef ZCL_BOOT_FLEET_BOARD_ROSTER_INTERNAL_H
#define ZCL_BOOT_FLEET_BOARD_ROSTER_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct boot_svc_ctx;
struct node_db;

/* Which half of a stream a proof speaks for, so an asking proof can never be
 * replayed as an answering one. */
enum fleet_board_roster_side {
    FLEET_BOARD_ROSTER_SIDE_ASK = 1,
    FLEET_BOARD_ROSTER_SIDE_ANSWER = 2,
    /* A push proof. Mixed into the signed message so an ask proof never
     * verifies as a push proof. */
    FLEET_BOARD_ROSTER_SIDE_PUSH = 3,
};

/* Everything one proof is bound to. The transcript and the connection
 * generation name this exact Noise session on both ends, so a proof seen on
 * one session proves nothing on another, and needs no clock. */
struct fleet_board_roster_bind {
    uint8_t network_genesis[32];
    uint8_t transcript_hash[32];
    uint64_t connection_generation;
    int64_t after;
};

/* Sign `out` (FLEET_BOARD_ROSTER_PROOF_BYTES: the board signing key, then its
 * signature) with this node's own board identity. */
bool fleet_board_roster_proof_make(enum fleet_board_roster_side side,
                                   const struct fleet_board_roster_bind *bind,
                                   uint8_t *out);
bool fleet_board_roster_proof_check(enum fleet_board_roster_side side,
                                    const struct fleet_board_roster_bind *bind,
                                    const uint8_t *proof);

/* The answering half: does this session's peer still stand on the roster?
 * False for a peer with a working pairing row (the pairing path decides for it, a
 * revoked row included; an active row with no resolvable delegation is not working), an unreadable pairing list, or anything but a MEMBER
 * verdict for `key`. Never verifies a signature. Refusals are counted. */
bool fleet_board_roster_standing(struct node_db *pairings,
                                 struct node_db *store,
                                 const uint8_t peer_noise[32],
                                 const uint8_t key[32], int64_t now);

/* The answering half at OPEN: standing, then the asking proof. */
bool fleet_board_roster_admit(struct node_db *pairings, struct node_db *store,
                              const struct fleet_board_roster_bind *bind,
                              const uint8_t peer_noise[32],
                              const uint8_t *proof, int64_t now);

/* The asking half, on this lane's tick: judge the answering proof at the head
 * of `rows`, and strip it so what remains is a plain answer. `*roster_only`
 * is true while this box holds no armed roster of its own: only sealed roster
 * and head rows are then taken from the answer, which is how a member first
 * arms. No key is known to check the proof against yet, so a revoked machine
 * can answer here until a head reaches this box: see the residual risk in
 * docs/agent/FLEET_BOARD.md. */
bool fleet_board_roster_answer_open(struct node_db *ndb,
                                    const struct fleet_board_roster_bind *bind,
                                    uint8_t *rows, size_t *len, int64_t now,
                                    bool *roster_only);

/* Remember the peer of a session that proved a member key to this box, and
 * that session (transcript, generation), so the pull goes back over the
 * session it dialled (a box behind NAT has no onion to be dialled at).
 * Bounded; the oldest entry goes first. */
void fleet_board_roster_learn(const uint8_t peer_noise[32],
                              const uint8_t key[32],
                              const uint8_t transcript[32],
                              uint64_t generation);
void fleet_board_roster_forget(void);
/* A committed roster row makes dial addresses and the pinned head stale. */
void fleet_board_roster_invalidate_cache(void);

/* The push's sending half asks what the roster answer would decide for this
 * exact session, counting and logging nothing: the key its peer proved here
 * with a verified asking proof ON THIS SESSION (the binding a roster OPEN
 * checks), in `key_out`, and that key's standing now. The read role is the
 * caller's to ask, as the answering half asks it. learned_peers copies the
 * Noise keys of the remembered peers, at most `cap`. */
bool fleet_board_roster_session_standing(struct node_db *pairings,
                                         struct node_db *store,
                                         const uint8_t peer_noise[32],
                                         const uint8_t transcript[32],
                                         uint64_t generation, int64_t now,
                                         uint8_t key_out[32]);
size_t fleet_board_roster_learned_peers(uint8_t (*out)[32], size_t cap);
bool fleet_board_roster_learned_session(const uint8_t noise[32],
                                        uint8_t transcript[32],
                                        uint64_t *generation);

/* The head row a roster answer leads with. The lane tick finds it, at most once
 * per ONIONS_REUSE_S from fleet_board_roster_targets; _pinned_head then costs an
 * answer one read by id, and only for a pull that has not reached that row. A
 * row that came in since the last refresh travels by its own number until then. */
void fleet_board_roster_pin_refresh(struct node_db *store, int64_t now);
struct db_fleet_board_post;
bool fleet_board_roster_pinned_head(struct node_db *store, int64_t after,
                                    struct db_fleet_board_post *out);

/* Ordered by progress through a single scan. Report only the furthest
 * stage reached, without retaining peer addresses or session keys. */
enum roster_selection {
    ROSTER_NOT_SCANNED, ROSTER_UNAVAILABLE, ROSTER_CLOSED,
    ROSTER_NO_READY_PEER, ROSTER_NO_SESSION, ROSTER_NO_MATCH,
    ROSTER_PAIRING_HELD, ROSTER_SELECTED
};
struct roster_targets {
    size_t count;
    enum roster_selection stage;
};

/* The Noise statics this lane may send a roster pull to right now: the
 * established session whose address is a sealed roster line's onion, or one
 * that already proved a member key here. Never any other peer, and none at
 * all without a fleet root, or with a gate switched off or a root the chain
 * refuses. A peer with a pairing row stays on the pairing lane. */
struct roster_targets fleet_board_roster_targets(struct boot_svc_ctx *svc,
                                  struct node_db *pairings,
                                  struct node_db *store, int64_t now,
                                  uint8_t (*out)[32], size_t cap);

uint64_t fleet_board_roster_refused_count(void);

/* The roster pull the lane and the wake both open. */
bool board_open_roster_pull(struct boot_svc_ctx *svc,
                            const uint8_t peer_noise[32]);

/* Roster wake (boot_fleet_board_wake.c). register runs from the fleet
 * service registration. tick is the quiet one-second branch: it does not
 * move the 15 s pull clock. forget drops due peers and the news mark. */
bool boot_fleet_board_wake_register(void);
void boot_fleet_board_wake_tick(struct boot_svc_ctx *svc, struct node_db *store,
                                int64_t now);
void boot_fleet_board_wake_forget(void);

struct fleet_board_post;

/* Roster push (boot_fleet_board_roster_push.c). register runs from the wake
 * registration. Offers return 1 when the OPEN is queued, 2 when an eligible
 * peer's outbound stream is busy, 0 when no OPEN was queued for another
 * reason, and -1 when the session is already known unsupported. A held
 * fan-out offer retains its original deadline, Noise identity, transcript,
 * generation and board key; it never falls back to addressed routing.
 * tick drains at most the inbox capacity into `store`, closing each receipt. */
bool boot_fleet_board_roster_push_register(void);
void boot_fleet_board_roster_push_forget(void);
int boot_fleet_board_roster_push_offer(struct boot_svc_ctx *svc,
                                       const uint8_t peer[32],
                                       const struct fleet_board_post *post);
/* Bind an offer to this exact live session and board key. Standing and read
 * authority are checked before reporting busy or building the OPEN. */
struct noise_transport_snapshot;
int boot_fleet_board_roster_push_offer_bound(
    struct boot_svc_ctx *svc, const uint8_t peer[32],
    const struct fleet_board_post *post, const struct noise_transport_snapshot *session,
    const uint8_t target[32]);
bool boot_fleet_board_roster_push_out_live(const uint8_t peer[32]);
void boot_fleet_board_roster_push_tick(struct node_db *store);

#ifdef ZCL_TESTING
struct mesh_stream;
int boot_fleet_board_roster_push_test_open(struct mesh_stream *st,
                                           const uint8_t *payload, size_t len);
void boot_fleet_board_roster_push_test_release(struct mesh_stream *st);
void boot_fleet_board_roster_push_test_published(
    void (*visit)(const struct mesh_stream *, void *), void *ctx);
void boot_fleet_board_roster_push_test_enable(bool on);
void boot_fleet_board_roster_push_test_unknown(bool on);
uint64_t boot_fleet_board_roster_push_test_unsupported(void);
size_t boot_fleet_board_roster_push_test_commit(struct node_db *store);
#endif

#endif /* ZCL_BOOT_FLEET_BOARD_ROSTER_INTERNAL_H */
