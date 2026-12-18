/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#ifndef ZCL_CONTROLLERS_BLOCKCHAIN_TREESTATE_H
#define ZCL_CONTROLLERS_BLOCKCHAIN_TREESTATE_H

#include "json/json.h"
#include <stdbool.h>

/* Largest canonical depth-32 Sapling frontier encoding: two optional leaves
 * (1 + 32 each), a one-byte compact size and 31 optional parents (1 + 32
 * each) is 1090 bytes. Anything longer is refused rather than served. */
#define ZCL_TREESTATE_MAX_STATE_BYTES 1090

/* z_gettreestate "hash_or_height": read-only zclassicd/ZIP-307 Sapling
 * commitment tree frontier of one active-chain block at or below the
 * provable tip. The frontier is served only after its recomputed root
 * equals the block header's hashFinalSaplingRoot; a block whose frontier
 * is not held by this node is refused, never reconstructed or guessed. */
bool rpc_z_gettreestate(const struct json_value *params, bool help,
                        struct json_value *result);

#endif
