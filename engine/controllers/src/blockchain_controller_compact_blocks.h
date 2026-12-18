/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#ifndef ZCL_CONTROLLERS_BLOCKCHAIN_COMPACT_BLOCKS_H
#define ZCL_CONTROLLERS_BLOCKCHAIN_COMPACT_BLOCKS_H

#include "json/json.h"
#include <stdbool.h>
#include <stddef.h>

#define ZCL_COMPACT_BLOCKS_MAX_PER_CALL 100
#define ZCL_COMPACT_BLOCKS_MAX_RESPONSE_BYTES ((size_t)4 * 1024 * 1024)
#define ZCL_COMPACT_CIPHERTEXT_PREFIX_BYTES 52

/* Read-only Sapling projection of verified active-chain disk bodies. Hash
 * identifiers use RPC display order; compact note fields keep wire byte order. */
bool rpc_getcompactblocks(const struct json_value *params, bool help,
                          struct json_value *result);

#endif
