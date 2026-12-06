/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Metadata-bound drop offers and bounded stream fragmentation. */
#include "boot_mesh_drop_internal.h"

#include "base/hex.h"
#include "base/serialize_le.h"
#include "crypto/sha3.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t drop_open_magic[8] = {'Z','2','3','D','R','O','P','1'};
static const uint8_t drop_fragment_magic[8] = {'Z','2','3','D','F','R','0','1'};

static bool drop_reserved_name(const char *name)
{
    static const char *const reserved[] = {
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4",
        "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2",
        "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };
    char upper[5] = {0};
    const char *dot = strchr(name, '.');
    size_t len = dot ? (size_t)(dot - name) : strlen(name);
    if (len < 3 || len > 4) return false;
    for (size_t i = 0; i < len; i++)
        upper[i] = name[i] >= 'a' && name[i] <= 'z'
            ? (char)(name[i] - 'a' + 'A') : name[i];
    for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++)
        if (strcmp(upper, reserved[i]) == 0) return true;
    return false;
}

static bool drop_name_char_valid(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}

static bool drop_name_shape_valid(const char *name)
{
    size_t len = strlen(name);
    if (name[0] == '.' || len > MESH_DROP_MAX_NAME_BYTES ||
        name[len - 1u] == '.')
        return false;
    for (size_t i = 0; i < len; i++)
        if (!drop_name_char_valid((unsigned char)name[i])) return false;
    return true;
}

bool mesh_drop_name_valid(const char *name)
{
    return name && name[0] && drop_name_shape_valid(name) &&
        !drop_reserved_name(name);
}

static bool drop_offer_live_valid(const struct mesh_private_object_offer_v1 *offer)
{
    if (!offer || offer->object_size_bytes == 0 ||
        offer->object_size_bytes > MESH_DROP_MAX_OBJECT_BYTES ||
        offer->chunk_size != MESH_PRIVATE_OBJECT_CHUNK_BYTES ||
        offer->issued_unix == 0 || offer->issued_unix > (uint64_t)INT64_MAX ||
        offer->expires_unix > (uint64_t)INT64_MAX ||
        offer->expires_unix <= offer->issued_unix)
        return false;
    uint64_t chunks = (offer->object_size_bytes +
        MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES - 1u) /
        MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES;
    uint64_t lifetime = offer->expires_unix - offer->issued_unix;
    return chunks > 0 && chunks <= UINT32_MAX && offer->chunk_count == chunks &&
        offer->ciphertext_size_bytes == offer->object_size_bytes +
            chunks * MESH_PRIVATE_OBJECT_TAG_BYTES &&
        lifetime <= MESH_DROP_TRANSFER_TIMEOUT_MS / 1000;
}

static void drop_metadata_nonce(const struct mesh_drop_open *open,
                                uint8_t out[32])
{
    static const uint8_t domain[] = "zcl.mesh.drop.metadata.v1";
    const struct mesh_private_object_offer_v1 *offer = &open->offer;
    uint8_t fields[42];
    uint16_t name_len = (uint16_t)strlen(open->name);
    zcl_write_u16_le(fields, name_len);
    zcl_write_u64_le(fields + 2, offer->object_size_bytes);
    zcl_write_u64_le(fields + 10, offer->ciphertext_size_bytes);
    zcl_write_u64_le(fields + 18, offer->issued_unix);
    zcl_write_u64_le(fields + 26, offer->expires_unix);
    zcl_write_u64_le(fields + 34, offer->connection_generation);
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, domain, sizeof(domain) - 1u);
    sha3_256_write(&hash, open->sha256, 32);
    sha3_256_write(&hash, (const uint8_t *)open->name, name_len);
    sha3_256_write(&hash, offer->network_genesis, 32);
    sha3_256_write(&hash, offer->pairing_id, 32);
    sha3_256_write(&hash, offer->source_master_pubkey, 32);
    sha3_256_write(&hash, offer->source_noise_static, 32);
    sha3_256_write(&hash, offer->target_master_pubkey, 32);
    sha3_256_write(&hash, offer->target_noise_static, 32);
    sha3_256_write(&hash, offer->transcript_hash, 32);
    sha3_256_write(&hash, offer->plaintext_root, 32);
    sha3_256_write(&hash, offer->ciphertext_root, 32);
    sha3_256_write(&hash, fields, sizeof(fields));
    sha3_256_finalize(&hash, out);
    memset(fields, 0, sizeof(fields));
}

static bool drop_nonce_matches(const struct mesh_drop_open *open)
{
    uint8_t expected[32];
    drop_metadata_nonce(open, expected);
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++) diff |= expected[i] ^ open->grant_nonce[i];
    memset(expected, 0, sizeof(expected));
    return diff == 0;
}

bool mesh_drop_grant_from_open(const struct mesh_drop_open *open,
                               struct db_mesh_capability_grant *grant)
{
    if (!open || !grant || !drop_offer_live_valid(&open->offer) ||
        !mesh_drop_name_valid(open->name) || !drop_nonce_matches(open))
        return false;
    const struct mesh_private_object_offer_v1 *offer = &open->offer;
    memset(grant, 0, sizeof(*grant));
    zcl_hex_encode(offer->pairing_id, 32, grant->pairing_id);
    memcpy(grant->target_master_pubkey, offer->target_master_pubkey, 32);
    memcpy(grant->target_noise_static, offer->target_noise_static, 32);
    grant->operation = MESH_CAPABILITY_PRIVATE_OBJECT_RECEIVE;
    memcpy(grant->plaintext_root, offer->plaintext_root, 32);
    memcpy(grant->ciphertext_root, offer->ciphertext_root, 32);
    grant->object_size_bytes = offer->object_size_bytes;
    grant->ciphertext_size_bytes = offer->ciphertext_size_bytes;
    grant->storage_limit_bytes = offer->object_size_bytes +
        offer->ciphertext_size_bytes;
    grant->transfer_limit_bytes = offer->ciphertext_size_bytes;
    grant->max_chunk_bytes = offer->chunk_size;
    grant->chunk_count = offer->chunk_count;
    grant->wall_limit_seconds = (uint32_t)(offer->expires_unix - offer->issued_unix);
    memcpy(grant->nonce, open->grant_nonce, 32);
    grant->deny_mask = MESH_CAPABILITY_DENY_MANDATORY;
    grant->issued_at = (int64_t)offer->issued_unix;
    grant->not_before = (int64_t)offer->issued_unix;
    grant->expires_at = (int64_t)offer->expires_unix;
    char derived[MESH_CAPABILITY_GRANT_ID_HEX + 1];
    if (!mesh_capability_grant_id_derive(grant, derived)) return false;
    uint8_t expected[32];
    bool unset = true;
    for (size_t i = 0; i < 32; i++) unset &= offer->grant_id[i] == 0;
    bool matches = zcl_hex_decode_lower(derived, expected, 32) &&
        (unset || memcmp(expected, offer->grant_id, 32) == 0);
    memset(expected, 0, sizeof(expected));
    if (!matches) return false;
    memcpy(grant->grant_id, derived, sizeof(grant->grant_id));
    struct ar_errors errors;
    return db_mesh_capability_grant_validate(grant, &errors);
}

bool mesh_drop_open_finalize(struct mesh_drop_open *open,
                             const uint8_t online_seed[32], uint8_t *wire,
                             size_t wire_cap, size_t *wire_len)
{
    if (!open || !online_seed || !wire || !wire_len ||
        !drop_offer_live_valid(&open->offer) ||
        !mesh_drop_name_valid(open->name))
        return false;
    drop_metadata_nonce(open, open->grant_nonce);
    struct db_mesh_capability_grant grant;
    memset(&grant, 0, sizeof(grant));
    zcl_hex_encode(open->offer.pairing_id, 32, grant.pairing_id);
    if (!mesh_drop_grant_from_open(open, &grant)) return false;
    if (!zcl_hex_decode_lower(grant.grant_id, open->offer.grant_id, 32) ||
        mesh_private_object_offer_request_id_v1_derive(
            &open->offer, open->grant_nonce, open->offer.request_id) !=
            MESH_PRIVATE_OBJECT_PROTO_OK ||
        mesh_private_object_offer_v1_sign(&open->offer, online_seed) !=
            MESH_PRIVATE_OBJECT_PROTO_OK)
        return false;
    size_t name_len = strlen(open->name);
    size_t needed = MESH_DROP_OPEN_FIXED_BYTES + name_len;
    if (wire_cap < needed) return false;
    memcpy(wire, drop_open_magic, sizeof(drop_open_magic));
    zcl_write_u16_le(wire + 8, (uint16_t)name_len);
    memcpy(wire + 10, open->sha256, 32);
    memcpy(wire + 42, open->grant_nonce, 32);
    if (mesh_private_object_offer_v1_encode(&open->offer, wire + 74) !=
        MESH_PRIVATE_OBJECT_PROTO_OK)
        return false;
    memcpy(wire + MESH_DROP_OPEN_FIXED_BYTES, open->name, name_len);
    *wire_len = needed;
    return true;
}

bool mesh_drop_open_decode(struct mesh_drop_open *open, const uint8_t *wire,
                           size_t wire_len)
{
    if (!open || !wire || wire_len < MESH_DROP_OPEN_FIXED_BYTES + 1u ||
        wire_len > MESH_DROP_OPEN_MAX_BYTES ||
        memcmp(wire, drop_open_magic, sizeof(drop_open_magic)) != 0)
        return false;
    memset(open, 0, sizeof(*open));
    uint16_t name_len = zcl_read_u16_le(wire + 8);
    if (name_len == 0 || wire_len != MESH_DROP_OPEN_FIXED_BYTES + name_len)
        return false;
    memcpy(open->name, wire + MESH_DROP_OPEN_FIXED_BYTES, name_len);
    open->name[name_len] = '\0';
    if (!mesh_drop_name_valid(open->name) ||
        mesh_private_object_offer_v1_decode(&open->offer, wire + 74,
            MESH_PRIVATE_OBJECT_OFFER_V1_WIRE_BYTES) !=
            MESH_PRIVATE_OBJECT_PROTO_OK ||
        !drop_offer_live_valid(&open->offer))
        return false;
    memcpy(open->sha256, wire + 10, 32);
    memcpy(open->grant_nonce, wire + 42, 32);
    struct db_mesh_capability_grant grant;
    return mesh_drop_grant_from_open(open, &grant);
}

bool mesh_drop_send_frame(struct mesh_stream *st, uint8_t kind,
                          const uint8_t *wire, size_t wire_len)
{
    if (!st || !wire || wire_len == 0 ||
        wire_len > MESH_PRIVATE_OBJECT_FRAME_MAX)
        return false;
    uint16_t count = (uint16_t)((wire_len + MESH_DROP_FRAGMENT_PAYLOAD_BYTES - 1u) /
        MESH_DROP_FRAGMENT_PAYLOAD_BYTES);
    uint8_t *packet = zcl_calloc(1, MESH_DROP_FRAGMENT_MAX, "mesh_drop_fragment");
    if (!packet) return false;
    bool ok = true;
    for (uint16_t index = 0; ok && index < count; index++) {
        size_t offset = (size_t)index * MESH_DROP_FRAGMENT_PAYLOAD_BYTES;
        size_t remaining = wire_len - offset;
        uint16_t payload = (uint16_t)(remaining < MESH_DROP_FRAGMENT_PAYLOAD_BYTES
            ? remaining : MESH_DROP_FRAGMENT_PAYLOAD_BYTES);
        memcpy(packet, drop_fragment_magic, sizeof(drop_fragment_magic));
        packet[8] = kind;
        packet[9] = 0;
        zcl_write_u32_le(packet + 10, (uint32_t)wire_len);
        zcl_write_u16_le(packet + 14, index);
        zcl_write_u16_le(packet + 16, count);
        zcl_write_u16_le(packet + 18, payload);
        memcpy(packet + MESH_DROP_FRAGMENT_HEADER_BYTES, wire + offset, payload);
        ok = mesh_stream_send(st, packet, MESH_DROP_FRAGMENT_HEADER_BYTES + payload);
    }
    if (!ok)
        LOG_ERROR("net.mesh_drop",
                  "fragment send failed used=%d ended=%d credit=%u",
                  (int)st->used, (int)st->ended, st->send_credit);
    memset(packet, 0, MESH_DROP_FRAGMENT_MAX);
    free(packet);
    return ok;
}

static bool drop_fragment_shape(const uint8_t *packet, size_t packet_len,
                                uint32_t *total, uint16_t *index,
                                uint16_t *count, uint16_t *payload)
{
    if (!packet || packet_len < MESH_DROP_FRAGMENT_HEADER_BYTES + 1u ||
        packet_len > MESH_DROP_FRAGMENT_MAX ||
        memcmp(packet, drop_fragment_magic, sizeof(drop_fragment_magic)) != 0 ||
        packet[9] != 0)
        return false;
    *total = zcl_read_u32_le(packet + 10);
    *index = zcl_read_u16_le(packet + 14);
    *count = zcl_read_u16_le(packet + 16);
    *payload = zcl_read_u16_le(packet + 18);
    if (*total == 0 || *total > MESH_PRIVATE_OBJECT_FRAME_MAX ||
        *count == 0 || *index >= *count ||
        packet_len != MESH_DROP_FRAGMENT_HEADER_BYTES + *payload)
        return false;
    uint16_t expected = (uint16_t)((*total + MESH_DROP_FRAGMENT_PAYLOAD_BYTES - 1u) /
        MESH_DROP_FRAGMENT_PAYLOAD_BYTES);
    return *count == expected && *payload <= MESH_DROP_FRAGMENT_PAYLOAD_BYTES;
}

static bool drop_fragment_sequence_valid(struct mesh_drop_reassembly *assembly,
    const uint8_t *packet, uint32_t total, uint16_t index, uint16_t count)
{
    if (assembly->received != 0)
        return assembly->expected == total && assembly->fragments == count &&
            assembly->kind == packet[8] && index == assembly->next_fragment;
    if (index != 0) return false;
    assembly->expected = total;
    assembly->fragments = count;
    assembly->kind = packet[8];
    return true;
}

static bool drop_fragment_append(struct mesh_drop_reassembly *assembly,
                                 const uint8_t *packet, uint16_t payload)
{
    if (payload > assembly->expected - assembly->received ||
        assembly->received + payload > sizeof(assembly->bytes))
        return false;
    memcpy(assembly->bytes + assembly->received,
           packet + MESH_DROP_FRAGMENT_HEADER_BYTES, payload);
    assembly->received += payload;
    assembly->next_fragment++;
    bool complete = assembly->received == assembly->expected &&
        assembly->next_fragment == assembly->fragments;
    bool partial = assembly->received < assembly->expected &&
        assembly->next_fragment < assembly->fragments;
    if (!complete && !partial) return false;
    assembly->ready = complete;
    return true;
}

bool mesh_drop_fragment_accept(struct mesh_drop_reassembly *assembly,
                               const uint8_t *packet, size_t packet_len)
{
    if (!assembly || assembly->ready) return false;
    uint32_t total;
    uint16_t index, count, payload;
    if (!drop_fragment_shape(packet, packet_len, &total, &index, &count,
                             &payload) ||
        !drop_fragment_sequence_valid(assembly, packet, total, index, count))
        return false;
    return drop_fragment_append(assembly, packet, payload);
}
