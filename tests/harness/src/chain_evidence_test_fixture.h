/* purpose: Share the chain-evidence test fixture within its registered group. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef Z23_CHAIN_EVIDENCE_TEST_FIXTURE_H
#define Z23_CHAIN_EVIDENCE_TEST_FIXTURE_H
#include "services/chain_evidence_authority_service.h"
#include "test/test_block_map.h"
#include "coins/coins_view.h"
#include "models/database.h"
struct auth_fixture {
    struct node_db ndb;
    struct block_map bm;
    struct active_chain chain;
    struct block_index *header_tip;
    struct coins_view_cache coins_tip;
    struct chain_state_repository csr;
    struct chain_evidence_controller authority;
    struct uint256 hashes[3];
    struct block_index blocks[3];
};
bool auth_fixture_init_at(struct auth_fixture *f, const char *path);
void auth_fixture_free(struct auth_fixture *f);
struct chain_evidence_controller_snapshot_meta auth_manifest(const struct auth_fixture *f);
#endif
