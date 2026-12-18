/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Fresh-node (walletless) compiled-checkpoint install eligibility and
 * P2P-discovered header-seed acquisition for state_offer_service. */
#ifndef ZCL_STATE_OFFER_FRESH_BOOTSTRAP_H
#define ZCL_STATE_OFFER_FRESH_BOOTSTRAP_H

#include <stdbool.h>
#include <stdint.h>

struct node_db;

/* True iff this datadir has no sovereign bundle marker, no legacy wallet.dat,
 * and zero wallet/Sapling keys and wallet transactions in node_db (fail-closed
 * on absent/unopened node_db when wallet.db exists, or on any SQLite error). */
bool state_offer_fresh_wallet_absent(const char *datadir, struct node_db *ndb);

/* True iff bundle_height matches a compiled ROM state checkpoint and this node
 * is a fresh walletless datadir, so staging the verified bundle without a
 * peer wallet_history export cannot orphan wallet state. */
bool state_offer_fresh_may_arm_without_history(const char *datadir,
                                               struct node_db *ndb,
                                               int32_t bundle_height);

/* Best-effort P2P-discovered header-seed fetch. Skips the download (true, no
 * network I/O) when a seed is already local: the non-empty root
 * <datadir>/block_index.bin boot_header_seed_import writes after importing
 * (and consuming) the staged copy, or the staged
 * <datadir>/bundles/block_index.bin itself. A datadir holding the
 * consensus-bundle-installed marker is skipped fail-closed (false, no network
 * I/O): installed state is never re-seeded. Otherwise probe host:port's RLS
 * directory and download a content-verified block_index.bin into
 * <datadir>/bundles/. Non-fatal. */
bool state_offer_fresh_fetch_header_seed(const char *datadir,
                                         const char *host, uint16_t port);

/* True iff a staged, non-empty <datadir>/bundles/block_index.bin is waiting
 * for boot_header_seed_import to consume it on respawn (no sovereign marker,
 * no imported root <datadir>/block_index.bin yet, and no .failed sibling). */
bool state_offer_fresh_header_seed_needs_respawn(const char *datadir);

/* Request a supervised respawn when a staged P2P-discovered header seed
 * (<datadir>/bundles/block_index.bin) landed alongside a bundle above the
 * current tip so boot_header_seed_import consumes it immediately instead of
 * crawling P2P headers for hours. Returns true iff respawn was requested. */
bool state_offer_fresh_maybe_respawn_for_header_seed(const char *datadir,
                                                     int32_t bundle_height);

#ifdef ZCL_TESTING
void state_offer_fresh_test_set_suppress_seed_respawn(bool suppress);
#endif

#endif
