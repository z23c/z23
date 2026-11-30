/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: authenticate retained public frames for the selected wallet chain. */
#ifndef Z23_WALLET_PUBLIC_FRAME_H
#define Z23_WALLET_PUBLIC_FRAME_H

#include "base/serialize_le.h"
#include "chain/chainparams.h"
#include "services/ironwood_checked_wire.h"
#include "validation/main_constants.h"

static inline bool wallet_public_frame_profile_eligible(void)
{
    const struct chain_research_descriptor *profile = chain_research_profile_current();
    return profile &&
        (profile == chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD) ||
         profile == chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2)) &&
        chain_params_get() == profile->chain;
}

/* This checks framing and identity, not authorization or block inclusion. */
static inline bool wallet_public_frame_checked(const struct transaction *tx)
{
    if (!wallet_public_frame_profile_eligible()) return false;
    const struct chain_research_descriptor *profile = chain_research_profile_current();
    const struct chain_research_descriptor *release2 = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2);
    struct v6_wire_view view;
    if (!ironwood_checked_wire(tx, MAX_BLOCK_SIZE, &view).ok) return false;
    return profile != release2 || (profile->release && view.header.size >= 12 &&
        zcl_read_u32_le(view.header.data + 8) == profile->release->signing_branch_id);
}
#endif
