/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Pure CAP_NONE wire codec and admission invariants for the
 * authenticated "rel" Mesh VPN NAT-traversal relay stream service.
 */
#ifndef ZCL_SERVICES_MESH_RELAY_PROTO_H
#define ZCL_SERVICES_MESH_RELAY_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MESH_RELAY_SERVICE_NAME "rel"
#define MESH_RELAY_MAGIC "ZRL1"
#define MESH_RELAY_DELIVER_MAGIC "ZRLD"
#define MESH_RELAY_MAGIC_LEN 4u
#define MESH_RELAY_PUBKEY_LEN 32u
#define MESH_RELAY_OPEN_LEN (MESH_RELAY_MAGIC_LEN + MESH_RELAY_PUBKEY_LEN)
/* Keep each relayed DATA chunk below both MESH_STREAM_PAYLOAD_MAX (65280)
 * and MESH_LOOP_WIRE_MAX (16384) while limiting Noise frame HOL jitter. */
#define MESH_RELAY_DATA_MAX 12288u
#define MESH_RELAY_WINDOW (128u * 1024u)
#define MESH_RELAY_MAX_SESSIONS 16u

enum mesh_relay_verdict {
    MESH_RELAY_OK = 0,
    MESH_RELAY_ERR_MALFORMED,
    MESH_RELAY_ERR_ZERO_PUBKEY,
    MESH_RELAY_ERR_SELF_LOOP,
    MESH_RELAY_ERR_NOT_PAIRED,
    MESH_RELAY_ERR_PEER_OFFLINE,
    MESH_RELAY_ERR_CAPACITY,
};

const char *mesh_relay_verdict_string(enum mesh_relay_verdict verdict);

/* Encode a 36-byte "ZRL1" + peer_pubkey OPEN payload.
 * Fails closed on NULL arguments or an all-zero pubkey. */
enum mesh_relay_verdict mesh_relay_encode_open(
    const uint8_t peer_pubkey[MESH_RELAY_PUBKEY_LEN],
    uint8_t out[MESH_RELAY_OPEN_LEN]);

/* Decode a 36-byte "ZRL1" + peer_pubkey OPEN payload.
 * Fails closed on wrong length, wrong magic, or an all-zero pubkey. */
enum mesh_relay_verdict mesh_relay_decode_open(
    const uint8_t *buf, size_t len,
    uint8_t out_pubkey[MESH_RELAY_PUBKEY_LEN]);

/* Encode a 36-byte "ZRLD" + origin_pubkey relay-delivery OPEN payload.
 * Sent by a relay node to the destination endpoint so the destination
 * terminates the 1-hop stream instead of re-relaying it. */
enum mesh_relay_verdict mesh_relay_encode_deliver(
    const uint8_t origin_pubkey[MESH_RELAY_PUBKEY_LEN],
    uint8_t out[MESH_RELAY_OPEN_LEN]);

/* Decode a 36-byte "ZRLD" + origin_pubkey relay-delivery OPEN payload.
 * Fails closed on wrong length, wrong magic, or an all-zero pubkey. */
enum mesh_relay_verdict mesh_relay_decode_deliver(
    const uint8_t *buf, size_t len,
    uint8_t out_origin[MESH_RELAY_PUBKEY_LEN]);

/* Validate a relay (source, destination) static pubkey pair.
 * Fails closed on NULL, all-zero pubkey, or self-loop (src == dst). */
enum mesh_relay_verdict mesh_relay_check_pair(
    const uint8_t src_pubkey[MESH_RELAY_PUBKEY_LEN],
    const uint8_t dst_pubkey[MESH_RELAY_PUBKEY_LEN]);

#endif /* ZCL_SERVICES_MESH_RELAY_PROTO_H */
