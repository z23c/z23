/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Pure CAP_NONE wire codec and admission invariants for the
 * authenticated "rel" Mesh VPN NAT-traversal relay stream service.
 */
// one-result-type-ok:pure-codec-verdicts:mesh_relay_proto returns closed enum mesh_relay_verdict values with no OS/IO reach

#include "services/mesh_relay_proto.h"

#include <string.h>

static bool relay_pubkey_is_zero(const uint8_t pk[MESH_RELAY_PUBKEY_LEN])
{
    uint8_t acc = 0;
    for (size_t i = 0; i < MESH_RELAY_PUBKEY_LEN; i++)
        acc |= pk[i];
    return acc == 0;
}

const char *mesh_relay_verdict_string(enum mesh_relay_verdict verdict)
{
    switch (verdict) {
    case MESH_RELAY_OK: return "ok";
    case MESH_RELAY_ERR_MALFORMED: return "malformed";
    case MESH_RELAY_ERR_ZERO_PUBKEY: return "zero_pubkey";
    case MESH_RELAY_ERR_SELF_LOOP: return "self_loop";
    case MESH_RELAY_ERR_NOT_PAIRED: return "not_paired";
    case MESH_RELAY_ERR_PEER_OFFLINE: return "peer_offline";
    case MESH_RELAY_ERR_CAPACITY: return "capacity";
    }
    return "unknown";
}

static enum mesh_relay_verdict relay_encode_tagged(
    const char magic[MESH_RELAY_MAGIC_LEN],
    const uint8_t peer_pubkey[MESH_RELAY_PUBKEY_LEN],
    uint8_t out[MESH_RELAY_OPEN_LEN])
{
    if (!peer_pubkey || !out)
        return MESH_RELAY_ERR_MALFORMED;
    if (relay_pubkey_is_zero(peer_pubkey))
        return MESH_RELAY_ERR_ZERO_PUBKEY;
    memcpy(out, magic, MESH_RELAY_MAGIC_LEN);
    memcpy(out + MESH_RELAY_MAGIC_LEN, peer_pubkey, MESH_RELAY_PUBKEY_LEN);
    return MESH_RELAY_OK;
}

static enum mesh_relay_verdict relay_decode_tagged(
    const char magic[MESH_RELAY_MAGIC_LEN],
    const uint8_t *buf, size_t len,
    uint8_t out_pubkey[MESH_RELAY_PUBKEY_LEN])
{
    if (!buf || !out_pubkey || len != MESH_RELAY_OPEN_LEN)
        return MESH_RELAY_ERR_MALFORMED;
    if (memcmp(buf, magic, MESH_RELAY_MAGIC_LEN) != 0)
        return MESH_RELAY_ERR_MALFORMED;
    if (relay_pubkey_is_zero(buf + MESH_RELAY_MAGIC_LEN))
        return MESH_RELAY_ERR_ZERO_PUBKEY;
    memcpy(out_pubkey, buf + MESH_RELAY_MAGIC_LEN, MESH_RELAY_PUBKEY_LEN);
    return MESH_RELAY_OK;
}

enum mesh_relay_verdict mesh_relay_encode_open(
    const uint8_t peer_pubkey[MESH_RELAY_PUBKEY_LEN],
    uint8_t out[MESH_RELAY_OPEN_LEN])
{
    return relay_encode_tagged(MESH_RELAY_MAGIC, peer_pubkey, out);
}

enum mesh_relay_verdict mesh_relay_decode_open(
    const uint8_t *buf, size_t len,
    uint8_t out_pubkey[MESH_RELAY_PUBKEY_LEN])
{
    return relay_decode_tagged(MESH_RELAY_MAGIC, buf, len, out_pubkey);
}

enum mesh_relay_verdict mesh_relay_encode_deliver(
    const uint8_t origin_pubkey[MESH_RELAY_PUBKEY_LEN],
    uint8_t out[MESH_RELAY_OPEN_LEN])
{
    return relay_encode_tagged(MESH_RELAY_DELIVER_MAGIC, origin_pubkey, out);
}

enum mesh_relay_verdict mesh_relay_decode_deliver(
    const uint8_t *buf, size_t len,
    uint8_t out_origin[MESH_RELAY_PUBKEY_LEN])
{
    return relay_decode_tagged(MESH_RELAY_DELIVER_MAGIC, buf, len, out_origin);
}

enum mesh_relay_verdict mesh_relay_check_pair(
    const uint8_t src_pubkey[MESH_RELAY_PUBKEY_LEN],
    const uint8_t dst_pubkey[MESH_RELAY_PUBKEY_LEN])
{
    if (!src_pubkey || !dst_pubkey)
        return MESH_RELAY_ERR_MALFORMED;
    if (relay_pubkey_is_zero(src_pubkey) || relay_pubkey_is_zero(dst_pubkey))
        return MESH_RELAY_ERR_ZERO_PUBKEY;
    if (memcmp(src_pubkey, dst_pubkey, MESH_RELAY_PUBKEY_LEN) == 0)
        return MESH_RELAY_ERR_SELF_LOOP;
    return MESH_RELAY_OK;
}
