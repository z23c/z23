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

/* Best-effort P2P-discovered header-seed fetch: when bundles/block_index.bin is
 * absent on a fresh node, probe host:port's RLS directory and download a
 * content-verified block_index.bin into <datadir>/bundles/. Non-fatal. */
bool state_offer_fresh_fetch_header_seed(const char *datadir,
                                         const char *host, uint16_t port);

#endif
