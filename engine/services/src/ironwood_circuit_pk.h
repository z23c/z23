/* purpose: Build and cache the verified PostNu6_3 proving key in pure C23. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_CIRCUIT_PK_H
#define ZCL_IRONWOOD_CIRCUIT_PK_H

#include "ironwood_halo2_prover.h"
#include "base/result.h"

/* Return the process-singleton PostNu6_3 proving key, self-verified 44/44
 * against the pinned verification key commitments on first initialization. */
struct zcl_result ironwood_circuit_pk_get(const struct ironwood_proving_key **out);

#endif

