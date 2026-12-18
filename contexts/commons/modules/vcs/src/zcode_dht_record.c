/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Canonical signed discovery and evidence DHT records. */

#include "vcs/zcode_dht_record.h"

#include "base/bytes.h"
#include "base/serialize_le.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "slhdsa/slhdsa_envelope.h"
#include "support/cleanse.h"

#include <string.h>

static const uint8_t record_magic[8] = {'Z', 'C', 'D', 'H',
                                        'T', 'R', 0x0d, 0x0a};

static bool record_zero(const uint8_t *value, size_t length)
{
  return !zcl_bytes_any_set(value, length);
}

static const char *record_authority_error_string(
    enum vcs_zcode_dht_record_error error)
{
  switch (error) {
  case VCS_ZCODE_DHT_RECORD_WINDOW: return "validity-window";
  case VCS_ZCODE_DHT_RECORD_DELEGATION_WINDOW:
    return "delegation-window-coverage";
  case VCS_ZCODE_DHT_RECORD_NOT_YET_VALID: return "not-yet-valid";
  case VCS_ZCODE_DHT_RECORD_EXPIRED: return "expired";
  case VCS_ZCODE_DHT_RECORD_DELEGATION: return "delegation";
  case VCS_ZCODE_DHT_RECORD_NETWORK: return "wrong-network";
  case VCS_ZCODE_DHT_RECORD_PROVIDER_ID: return "provider-id";
  case VCS_ZCODE_DHT_RECORD_SIGNER: return "delegated-signer";
  case VCS_ZCODE_DHT_RECORD_SIGNATURE: return "record-signature";
  case VCS_ZCODE_DHT_RECORD_CHAIN: return "chain-authorization";
  default: break;
  }
  return "unknown";
}

const char *vcs_zcode_dht_record_error_string(
    enum vcs_zcode_dht_record_error error)
{
  switch (error) {
  case VCS_ZCODE_DHT_RECORD_OK: return "ok";
  case VCS_ZCODE_DHT_RECORD_NULL: return "null-argument";
  case VCS_ZCODE_DHT_RECORD_SIZE: return "wire-size";
  case VCS_ZCODE_DHT_RECORD_MAGIC: return "wire-magic";
  case VCS_ZCODE_DHT_RECORD_VERSION_ERROR: return "wire-version";
  case VCS_ZCODE_DHT_RECORD_KIND: return "record-kind";
  case VCS_ZCODE_DHT_RECORD_NAMESPACE: return "namespace";
  case VCS_ZCODE_DHT_RECORD_ROOT: return "root-shape";
  case VCS_ZCODE_DHT_RECORD_OWNER_GROUP: return "owner-group";
  case VCS_ZCODE_DHT_RECORD_SEQUENCE: return "record-sequence";
  default: break;
  }
  return record_authority_error_string(error);
}

static size_t namespace_length(const char name[VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES])
{
  size_t length = 0;
  while (length < VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES && name[length])
    length++;
  return length;
}

static bool namespace_valid(
    const char name[VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES], size_t *length_out)
{
  size_t length = namespace_length(name);
  if (length == 0 || length > VCS_ZCODE_DHT_RECORD_NAMESPACE_MAX)
    return false;
  for (size_t i = 0; i < length; i++) {
    unsigned char c = (unsigned char)name[i];
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
          c == '_' || c == '-'))
      return false;
  }
  for (size_t i = length; i < VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES; i++) {
    if (name[i] != '\0')
      return false;
  }
  if (length_out)
    *length_out = length;
  return true;
}

bool vcs_zcode_dht_record_key(
    const uint8_t network_genesis[32],
    enum vcs_zcode_dht_record_kind kind,
    const char namespace_name[VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES],
    const uint8_t root[32], uint8_t out[32])
{
  if (!network_genesis || !namespace_name || !root || !out ||
      !zcl_bytes_any_set(network_genesis, 32) || !zcl_bytes_any_set(root, 32) ||
      !namespace_valid(namespace_name, NULL) ||
      kind < VCS_ZCODE_DHT_RECORD_PROVIDER ||
      kind > VCS_ZCODE_DHT_RECORD_AGENT_SCOPE)
    return false;
  struct sha3_256_ctx hash;
  const uint8_t kind_byte = (uint8_t)kind;
  sha3_256_init(&hash);
  sha3_256_write(&hash, (const uint8_t *)VCS_ZCODE_DHT_RECORD_KEY_DOMAIN,
                 sizeof(VCS_ZCODE_DHT_RECORD_KEY_DOMAIN));
  sha3_256_write(&hash, network_genesis, 32);
  sha3_256_write(&hash, &kind_byte, sizeof(kind_byte));
  sha3_256_write(&hash, (const uint8_t *)namespace_name,
                 VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES);
  sha3_256_write(&hash, root, 32);
  sha3_256_finalize(&hash, out);
  return true;
}

static uint64_t max_window(enum vcs_zcode_dht_record_kind kind)
{
  switch (kind) {
  case VCS_ZCODE_DHT_RECORD_PROVIDER:
    return VCS_ZCODE_DHT_PROVIDER_MAX_SECONDS;
  case VCS_ZCODE_DHT_RECORD_POINTER:
    return VCS_ZCODE_DHT_POINTER_MAX_SECONDS;
  case VCS_ZCODE_DHT_RECORD_STORAGE_ACK:
    return VCS_ZCODE_DHT_STORAGE_ACK_MAX_SECONDS;
  case VCS_ZCODE_DHT_RECORD_SOURCE_REPRODUCTION_ACK:
    return VCS_ZCODE_DHT_SOURCE_REPRODUCTION_ACK_MAX_SECONDS;
  case VCS_ZCODE_DHT_RECORD_AGENT_SCOPE:
    return VCS_ZCODE_DHT_AGENT_SCOPE_MAX_SECONDS;
  }
  return 0;
}

static enum vcs_zcode_dht_record_error record_kind_roots(
    const struct vcs_zcode_dht_record *record)
{
  if (record->kind == VCS_ZCODE_DHT_RECORD_POINTER) {
    if (!zcl_bytes_any_set(record->semantic_root, 32) ||
        !record_zero(record->owner_group, 32))
      return zcl_bytes_any_set(record->owner_group, 32)
                 ? VCS_ZCODE_DHT_RECORD_OWNER_GROUP
                 : VCS_ZCODE_DHT_RECORD_ROOT;
  } else if (record->kind ==
             VCS_ZCODE_DHT_RECORD_SOURCE_REPRODUCTION_ACK) {
    if (!zcl_bytes_any_set(record->semantic_root, 32))
      return VCS_ZCODE_DHT_RECORD_ROOT;
  } else if (!record_zero(record->semantic_root, 32)) {
    return VCS_ZCODE_DHT_RECORD_ROOT;
  }
  if (record->kind == VCS_ZCODE_DHT_RECORD_STORAGE_ACK ||
      record->kind == VCS_ZCODE_DHT_RECORD_SOURCE_REPRODUCTION_ACK) {
    if (!zcl_bytes_any_set(record->owner_group, 32))
      return VCS_ZCODE_DHT_RECORD_OWNER_GROUP;
  } else if (!record_zero(record->owner_group, 32)) {
    return VCS_ZCODE_DHT_RECORD_OWNER_GROUP;
  }
  return VCS_ZCODE_DHT_RECORD_OK;
}

static enum vcs_zcode_dht_record_error record_shape(
    const struct vcs_zcode_dht_record *record)
{
  if (!record)
    return VCS_ZCODE_DHT_RECORD_NULL;
  if (!max_window(record->kind))
    return VCS_ZCODE_DHT_RECORD_KIND;
  if (!namespace_valid(record->namespace_name, NULL))
    return VCS_ZCODE_DHT_RECORD_NAMESPACE;
  if (!zcl_bytes_any_set(record->network_genesis, 32) ||
      !zcl_bytes_any_set(record->transport_root, 32))
    return VCS_ZCODE_DHT_RECORD_ROOT;
  enum vcs_zcode_dht_record_error error = record_kind_roots(record);
  if (error != VCS_ZCODE_DHT_RECORD_OK)
    return error;
  if (!zcl_bytes_any_set(record->provider_node_id, 32))
    return VCS_ZCODE_DHT_RECORD_PROVIDER_ID;
  if (!record->sequence || record->sequence > (uint64_t)INT64_MAX)
    return VCS_ZCODE_DHT_RECORD_SEQUENCE;
  uint64_t limit = max_window(record->kind);
  if (!record->not_before || record->expiry <= record->not_before ||
      record->expiry - record->not_before > limit)
    return VCS_ZCODE_DHT_RECORD_WINDOW;
  if (record->delegation.not_before > record->not_before ||
      record->delegation.doc.expiry < record->expiry)
    return VCS_ZCODE_DHT_RECORD_DELEGATION_WINDOW;
  return VCS_ZCODE_DHT_RECORD_OK;
}

static size_t record_write_unsigned(
    const struct vcs_zcode_dht_record *record,
    uint8_t wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES])
{
  size_t namespace_len = namespace_length(record->namespace_name);
  size_t off = 0;
  memcpy(wire + off, record_magic, sizeof(record_magic));
  off += sizeof(record_magic);
  zcl_write_u16_le(wire + off, VCS_ZCODE_DHT_RECORD_VERSION);
  off += 2;
  wire[off++] = (uint8_t)record->kind;
  wire[off++] = (uint8_t)namespace_len;
  memset(wire + off, 0, VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES);
  memcpy(wire + off, record->namespace_name, namespace_len);
  off += VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES;
  memcpy(wire + off, record->network_genesis, 32);
  off += 32;
  memcpy(wire + off, record->semantic_root, 32);
  off += 32;
  memcpy(wire + off, record->transport_root, 32);
  off += 32;
  memcpy(wire + off, record->provider_node_id, 32);
  off += 32;
  memcpy(wire + off, record->owner_group, 32);
  off += 32;
  zcl_write_u64_le(wire + off, record->sequence);
  off += 8;
  zcl_write_u64_le(wire + off, record->not_before);
  off += 8;
  zcl_write_u64_le(wire + off, record->expiry);
  off += 8;
  if (vcs_zcode_dht_delegation_encode(&record->delegation, wire + off) !=
      VCS_ZCODE_DHT_DELEGATION_OK)
    return 0;
  off += VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES;
  return off;
}

static enum vcs_zcode_dht_record_error record_delegation_binding(
    const struct vcs_zcode_dht_record *record)
{
  if (memcmp(record->delegation.network_genesis, record->network_genesis,
             32) != 0)
    return VCS_ZCODE_DHT_RECORD_NETWORK;
  uint8_t derived[32];
  if (!vcs_zcode_dht_delegation_node_id(derived, &record->delegation) ||
      memcmp(derived, record->provider_node_id, 32) != 0)
    return VCS_ZCODE_DHT_RECORD_PROVIDER_ID;
  return VCS_ZCODE_DHT_RECORD_OK;
}

static enum vcs_zcode_dht_record_error record_sign_bytes(
    uint8_t signature[64], const uint8_t *wire, size_t unsigned_len,
    const uint8_t online_seed[32],
    const struct vcs_zcode_dht_delegation *delegation)
{
  uint8_t pubkey[32], secret[32];
  ed25519_keypair(pubkey, secret, online_seed);
  if (memcmp(pubkey, delegation->online_pubkey, 32) != 0) {
    memory_cleanse(secret, sizeof(secret));
    return VCS_ZCODE_DHT_RECORD_SIGNER;
  }
  uint8_t preimage[sizeof(VCS_ZCODE_DHT_RECORD_SIGNATURE_DOMAIN) +
                   VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
  size_t off = 0;
  memcpy(preimage + off, VCS_ZCODE_DHT_RECORD_SIGNATURE_DOMAIN,
         sizeof(VCS_ZCODE_DHT_RECORD_SIGNATURE_DOMAIN));
  off += sizeof(VCS_ZCODE_DHT_RECORD_SIGNATURE_DOMAIN);
  memcpy(preimage + off, wire, unsigned_len);
  off += unsigned_len;
  ed25519_sign(signature, preimage, off, secret, pubkey);
  memory_cleanse(secret, sizeof(secret));
  memory_cleanse(preimage, off);
  return VCS_ZCODE_DHT_RECORD_OK;
}

enum vcs_zcode_dht_record_error vcs_zcode_dht_record_sign(
    struct vcs_zcode_dht_record *record, const uint8_t online_seed[32])
{
  if (!record || !online_seed)
    return VCS_ZCODE_DHT_RECORD_NULL;
  enum vcs_zcode_dht_record_error error = record_shape(record);
  if (error != VCS_ZCODE_DHT_RECORD_OK)
    return error;
  error = record_delegation_binding(record);
  if (error != VCS_ZCODE_DHT_RECORD_OK)
    return error;
  if (vcs_zcode_dht_delegation_verify(
          &record->delegation, record->network_genesis, NULL, 0, NULL,
          record->not_before) != VCS_ZCODE_DHT_DELEGATION_OK)
    return VCS_ZCODE_DHT_RECORD_DELEGATION;
  uint8_t wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
  size_t unsigned_len = record_write_unsigned(record, wire);
  if (!unsigned_len)
    return VCS_ZCODE_DHT_RECORD_DELEGATION;
  return record_sign_bytes(record->signature, wire, unsigned_len, online_seed,
                           &record->delegation);
}

enum vcs_zcode_dht_record_error vcs_zcode_dht_record_encode(
    const struct vcs_zcode_dht_record *record,
    uint8_t wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES])
{
  if (!record || !wire)
    return VCS_ZCODE_DHT_RECORD_NULL;
  enum vcs_zcode_dht_record_error error = record_shape(record);
  if (error != VCS_ZCODE_DHT_RECORD_OK)
    return error;
  error = record_delegation_binding(record);
  if (error != VCS_ZCODE_DHT_RECORD_OK)
    return error;
  if (!zcl_bytes_any_set(record->signature, sizeof(record->signature)))
    return VCS_ZCODE_DHT_RECORD_SIGNATURE;
  size_t off = record_write_unsigned(record, wire);
  if (!off)
    return VCS_ZCODE_DHT_RECORD_DELEGATION;
  memcpy(wire + off, record->signature, sizeof(record->signature));
  off += sizeof(record->signature);
  return off == VCS_ZCODE_DHT_RECORD_WIRE_BYTES ? VCS_ZCODE_DHT_RECORD_OK
                                                : VCS_ZCODE_DHT_RECORD_SIZE;
}

enum vcs_zcode_dht_record_error vcs_zcode_dht_record_id(
    const struct vcs_zcode_dht_record *record, uint8_t out[32])
{
  if (!record || !out)
    return VCS_ZCODE_DHT_RECORD_NULL;
  uint8_t wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
  enum vcs_zcode_dht_record_error error =
      vcs_zcode_dht_record_encode(record, wire);
  if (error != VCS_ZCODE_DHT_RECORD_OK) {
    memset(out, 0, 32);
    return error;
  }
  struct sha3_256_ctx sha;
  sha3_256_init(&sha);
  sha3_256_write(&sha, (const uint8_t *)VCS_ZCODE_DHT_RECORD_ID_DOMAIN,
                 sizeof(VCS_ZCODE_DHT_RECORD_ID_DOMAIN));
  sha3_256_write(&sha, wire, sizeof(wire));
  sha3_256_finalize(&sha, out);
  return VCS_ZCODE_DHT_RECORD_OK;
}

static enum vcs_zcode_dht_record_error record_read_unsigned(
    const uint8_t *wire, struct vcs_zcode_dht_record *record,
    size_t *unsigned_len)
{
  if (memcmp(wire, record_magic, sizeof(record_magic)) != 0)
    return VCS_ZCODE_DHT_RECORD_MAGIC;
  if (zcl_read_u16_le(wire + 8) != VCS_ZCODE_DHT_RECORD_VERSION)
    return VCS_ZCODE_DHT_RECORD_VERSION_ERROR;
  uint8_t kind = wire[10], namespace_len = wire[11];
  if (!max_window((enum vcs_zcode_dht_record_kind)kind))
    return VCS_ZCODE_DHT_RECORD_KIND;
  if (namespace_len == 0 || namespace_len > VCS_ZCODE_DHT_RECORD_NAMESPACE_MAX)
    return VCS_ZCODE_DHT_RECORD_NAMESPACE;
  size_t off = 12;
  memcpy(record->namespace_name, wire + off, namespace_len);
  for (size_t i = namespace_len; i < VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES;
       i++) {
    if (wire[off + i] != 0)
      return VCS_ZCODE_DHT_RECORD_NAMESPACE;
  }
  off += VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES;
  record->kind = (enum vcs_zcode_dht_record_kind)kind;
  memcpy(record->network_genesis, wire + off, 32);
  off += 32;
  memcpy(record->semantic_root, wire + off, 32);
  off += 32;
  memcpy(record->transport_root, wire + off, 32);
  off += 32;
  memcpy(record->provider_node_id, wire + off, 32);
  off += 32;
  memcpy(record->owner_group, wire + off, 32);
  off += 32;
  record->sequence = zcl_read_u64_le(wire + off);
  off += 8;
  record->not_before = zcl_read_u64_le(wire + off);
  off += 8;
  record->expiry = zcl_read_u64_le(wire + off);
  off += 8;
  if (vcs_zcode_dht_delegation_decode(
          &record->delegation, wire + off,
          VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES) !=
      VCS_ZCODE_DHT_DELEGATION_OK)
    return VCS_ZCODE_DHT_RECORD_DELEGATION;
  off += VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES;
  memcpy(record->signature, wire + off, sizeof(record->signature));
  *unsigned_len = off;
  return record_shape(record);
}

static bool record_signature_valid(const struct vcs_zcode_dht_record *record,
                                   const uint8_t *wire, size_t unsigned_len)
{
  uint8_t preimage[sizeof(VCS_ZCODE_DHT_RECORD_SIGNATURE_DOMAIN) +
                   VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
  size_t off = 0;
  memcpy(preimage + off, VCS_ZCODE_DHT_RECORD_SIGNATURE_DOMAIN,
         sizeof(VCS_ZCODE_DHT_RECORD_SIGNATURE_DOMAIN));
  off += sizeof(VCS_ZCODE_DHT_RECORD_SIGNATURE_DOMAIN);
  memcpy(preimage + off, wire, unsigned_len);
  off += unsigned_len;
  bool valid = ed25519_verify(record->signature, preimage, off,
                              record->delegation.online_pubkey);
  memory_cleanse(preimage, off);
  return valid;
}

enum vcs_zcode_dht_record_error vcs_zcode_dht_record_parse(
    const uint8_t *wire, size_t wire_len,
    const struct vcs_zcode_dht_record_verify_context *verify,
    struct vcs_zcode_dht_record *out)
{
  if (!out)
    return VCS_ZCODE_DHT_RECORD_NULL;
  memset(out, 0, sizeof(*out));
  if (!wire || !verify)
    return VCS_ZCODE_DHT_RECORD_NULL;
  if (wire_len != VCS_ZCODE_DHT_RECORD_WIRE_BYTES)
    return VCS_ZCODE_DHT_RECORD_SIZE;
  struct vcs_zcode_dht_record parsed;
  memset(&parsed, 0, sizeof(parsed));
  size_t unsigned_len = 0;
  enum vcs_zcode_dht_record_error error =
      record_read_unsigned(wire, &parsed, &unsigned_len);
  if (error != VCS_ZCODE_DHT_RECORD_OK)
    return error;
  if (memcmp(parsed.network_genesis, verify->network_genesis, 32) != 0)
    return VCS_ZCODE_DHT_RECORD_NETWORK;
  error = record_delegation_binding(&parsed);
  if (error != VCS_ZCODE_DHT_RECORD_OK)
    return error;
  if (verify->now_unix < parsed.not_before)
    return VCS_ZCODE_DHT_RECORD_NOT_YET_VALID;
  if (verify->now_unix >= parsed.expiry)
    return VCS_ZCODE_DHT_RECORD_EXPIRED;
  if (vcs_zcode_dht_delegation_verify(
          &parsed.delegation, verify->network_genesis, NULL, 0, NULL,
          verify->now_unix) != VCS_ZCODE_DHT_DELEGATION_OK)
    return VCS_ZCODE_DHT_RECORD_DELEGATION;
  if (!record_signature_valid(&parsed, wire, unsigned_len))
    return VCS_ZCODE_DHT_RECORD_SIGNATURE;
  if (verify->authority_verify &&
      !verify->authority_verify(verify->authority_ctx, &parsed.delegation))
    return VCS_ZCODE_DHT_RECORD_CHAIN;
  *out = parsed;
  return VCS_ZCODE_DHT_RECORD_OK;
}

static enum vcs_zcode_dht_record_error record_persisted_binding(
    const struct vcs_zcode_dht_record *parsed,
    const struct vcs_zcode_dht_record_verify_context *verify)
{
  if (memcmp(parsed->network_genesis, verify->network_genesis, 32) != 0)
    return VCS_ZCODE_DHT_RECORD_NETWORK;
  enum vcs_zcode_dht_record_error error = record_delegation_binding(parsed);
  if (error != VCS_ZCODE_DHT_RECORD_OK)
    return error;
  if (verify->now_unix < parsed->not_before)
    return VCS_ZCODE_DHT_RECORD_NOT_YET_VALID;
  return VCS_ZCODE_DHT_RECORD_OK;
}

enum vcs_zcode_dht_record_error vcs_zcode_dht_record_parse_persisted(
    const uint8_t *wire, size_t wire_len,
    const struct vcs_zcode_dht_record_verify_context *verify,
    bool *expired_out, struct vcs_zcode_dht_record *out)
{
  if (expired_out)
    *expired_out = false;
  if (!out)
    return VCS_ZCODE_DHT_RECORD_NULL;
  memset(out, 0, sizeof(*out));
  if (!wire || !verify || !expired_out)
    return VCS_ZCODE_DHT_RECORD_NULL;
  if (wire_len != VCS_ZCODE_DHT_RECORD_WIRE_BYTES)
    return VCS_ZCODE_DHT_RECORD_SIZE;
  struct vcs_zcode_dht_record parsed;
  memset(&parsed, 0, sizeof(parsed));
  size_t unsigned_len = 0;
  enum vcs_zcode_dht_record_error error =
      record_read_unsigned(wire, &parsed, &unsigned_len);
  if (error != VCS_ZCODE_DHT_RECORD_OK)
    return error;
  error = record_persisted_binding(&parsed, verify);
  if (error != VCS_ZCODE_DHT_RECORD_OK)
    return error;
  uint64_t signature_time = verify->now_unix < parsed.expiry
                                ? verify->now_unix
                                : parsed.not_before;
  if (vcs_zcode_dht_delegation_verify(
          &parsed.delegation, verify->network_genesis, NULL, 0, NULL,
          signature_time) != VCS_ZCODE_DHT_DELEGATION_OK)
    return VCS_ZCODE_DHT_RECORD_DELEGATION;
  if (!record_signature_valid(&parsed, wire, unsigned_len))
    return VCS_ZCODE_DHT_RECORD_SIGNATURE;
  if (verify->authority_verify &&
      !verify->authority_verify(verify->authority_ctx, &parsed.delegation))
    return VCS_ZCODE_DHT_RECORD_CHAIN;
  *expired_out = verify->now_unix >= parsed.expiry;
  *out = parsed;
  return VCS_ZCODE_DHT_RECORD_OK;
}

static bool record_slot_equal(const struct vcs_zcode_dht_record *a,
                              const struct vcs_zcode_dht_record *b)
{
  if (a->kind != b->kind || a->sequence != b->sequence ||
      strcmp(a->namespace_name, b->namespace_name) != 0 ||
      memcmp(a->network_genesis, b->network_genesis, 32) != 0 ||
      memcmp(a->provider_node_id, b->provider_node_id, 32) != 0 ||
      memcmp(a->delegation.doc.master_pubkey,
             b->delegation.doc.master_pubkey, 32) != 0)
    return false;
  if (a->kind == VCS_ZCODE_DHT_RECORD_POINTER)
    return memcmp(a->semantic_root, b->semantic_root, 32) == 0;
  return memcmp(a->transport_root, b->transport_root, 32) == 0;
}

static bool record_content_equal(const struct vcs_zcode_dht_record *a,
                                 const struct vcs_zcode_dht_record *b)
{
  uint8_t ad[VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES];
  uint8_t bd[VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES];
  if (vcs_zcode_dht_delegation_encode(&a->delegation, ad) !=
          VCS_ZCODE_DHT_DELEGATION_OK ||
      vcs_zcode_dht_delegation_encode(&b->delegation, bd) !=
          VCS_ZCODE_DHT_DELEGATION_OK)
    return false;
  return a->kind == b->kind &&
         strcmp(a->namespace_name, b->namespace_name) == 0 &&
         memcmp(a->network_genesis, b->network_genesis, 32) == 0 &&
         memcmp(a->semantic_root, b->semantic_root, 32) == 0 &&
         memcmp(a->transport_root, b->transport_root, 32) == 0 &&
         memcmp(a->provider_node_id, b->provider_node_id, 32) == 0 &&
         memcmp(a->owner_group, b->owner_group, 32) == 0 &&
         a->sequence == b->sequence && a->not_before == b->not_before &&
         a->expiry == b->expiry && memcmp(ad, bd, sizeof(ad)) == 0 &&
         memcmp(a->signature, b->signature, sizeof(a->signature)) == 0;
}

bool vcs_zcode_dht_record_conflicts(
    const struct vcs_zcode_dht_record *a,
    const struct vcs_zcode_dht_record *b)
{
  if (!a || !b || a == b || !record_slot_equal(a, b))
    return false;
  return !record_content_equal(a, b);
}

bool vcs_zcode_dht_record_same_stream(
    const struct vcs_zcode_dht_record *a,
    const struct vcs_zcode_dht_record *b)
{
  if (!a || !b || a->kind != b->kind ||
      strcmp(a->namespace_name, b->namespace_name) != 0 ||
      memcmp(a->network_genesis, b->network_genesis, 32) != 0 ||
      memcmp(a->provider_node_id, b->provider_node_id, 32) != 0 ||
      memcmp(a->delegation.doc.master_pubkey,
             b->delegation.doc.master_pubkey, 32) != 0)
    return false;
  const uint8_t *a_root = a->kind == VCS_ZCODE_DHT_RECORD_POINTER
                              ? a->semantic_root : a->transport_root;
  const uint8_t *b_root = b->kind == VCS_ZCODE_DHT_RECORD_POINTER
                              ? b->semantic_root : b->transport_root;
  return memcmp(a_root, b_root, 32) == 0;
}

bool vcs_zcode_dht_record_contradicts(
    const struct vcs_zcode_dht_record *a,
    const struct vcs_zcode_dht_record *b)
{
  if (!a || !b || a == b)
    return false;
  if (a->kind != VCS_ZCODE_DHT_RECORD_SOURCE_REPRODUCTION_ACK)
    return false;
  if (!vcs_zcode_dht_record_same_stream(a, b))
    return false;
  /* Both shapes are codec-valid, so both semantic_roots are nonzero and
   * inequality is a real disagreement about what the bytes re-derive to. */
  return memcmp(a->semantic_root, b->semantic_root, 32) != 0;
}

bool vcs_zcode_dht_record_conflicted_at(
    const struct vcs_zcode_dht_record *records, size_t count, size_t index)
{
  uint8_t wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
  if (!records || index >= count ||
      vcs_zcode_dht_record_encode(&records[index], wire) !=
          VCS_ZCODE_DHT_RECORD_OK)
    return false;
  for (size_t i = 0; i < count; i++)
    if (i != index &&
        (vcs_zcode_dht_record_conflicts(&records[index], &records[i]) ||
         vcs_zcode_dht_record_contradicts(&records[index], &records[i])))
      return true;
  return false;
}

bool vcs_zcode_dht_record_superseded_at(
    const struct vcs_zcode_dht_record *records, size_t count, size_t index)
{
  if (!records || index >= count ||
      vcs_zcode_dht_record_conflicted_at(records, count, index))
    return false;
  for (size_t i = 0; i < count; i++)
    if (i != index &&
        !vcs_zcode_dht_record_conflicted_at(records, count, i) &&
        vcs_zcode_dht_record_same_stream(&records[index], &records[i]) &&
        records[i].sequence > records[index].sequence)
      return true;
  return false;
}

/* The PQ codec is deliberately separate from the delegated legacy codec. */
static const uint8_t pq_record_magic[8] = {'Z', '2', '3', 'D', 'H', 'T', 'P', 'Q'};

struct pq_record_span {
  const void *data;
  size_t size;
};

static bool pq_record_disjoint(const struct pq_record_span *spans, size_t count)
{
  for (size_t i = 0; i < count; ++i) {
    uintptr_t a = (uintptr_t)spans[i].data;
    if (spans[i].size > UINTPTR_MAX - a)
      return false;
    for (size_t j = 0; j < i; ++j) {
      uintptr_t b = (uintptr_t)spans[j].data;
      if (a < b + spans[j].size && b < a + spans[i].size)
        return false;
    }
  }
  return true;
}

static bool pq_record_locator_byte(unsigned char c)
{
  if (c >= 'a' && c <= 'z') return true;
  if (c >= 'A' && c <= 'Z') return true;
  if (c >= '0' && c <= '9') return true;
  return c == '.' || c == '_' || c == '-' || c == ':' || c == '/';
}

static bool pq_record_locator_valid(const char *locator)
{
  bool ended = false;
  if (locator[0] == '\0') return false;
  for (size_t i = 0; i < ZCODE_DHT_RECORD_PQ_LOCATOR_BYTES; ++i) {
    if (locator[i] == '\0') {
      ended = true;
    } else {
      if (ended) return false;
      if (!pq_record_locator_byte((unsigned char)locator[i])) return false;
    }
  }
  return ended;
}

static bool pq_record_shape(const struct zcode_dht_record_pq *record)
{
  if (record->record_kind < VCS_ZCODE_DHT_RECORD_PROVIDER) return false;
  if (record->record_kind > VCS_ZCODE_DHT_RECORD_AGENT_SCOPE) return false;
  if (!zcl_bytes_any_set(record->namespace_key, 32)) return false;
  if (!zcl_bytes_any_set(record->value_root, 32)) return false;
  if (!zcl_bytes_any_set(record->signer_pk, 48)) return false;
  if (record->expires_at < record->issued_at) return false;
  return pq_record_locator_valid(record->locator);
}

static void pq_record_write(const struct zcode_dht_record_pq *record,
                            uint8_t *wire)
{
  memcpy(wire, pq_record_magic, 8);
  wire[8] = 1;
  wire[9] = ZCL_SLHDSA_ENV_SHAKE_192S;
  zcl_write_u16_le(wire + 10, record->record_kind);
  memcpy(wire + 12, record->namespace_key, 32);
  memcpy(wire + 44, record->value_root, 32);
  zcl_write_u64_le(wire + 76, record->sequence);
  zcl_write_u64_le(wire + 84, record->issued_at);
  zcl_write_u64_le(wire + 92, record->expires_at);
  memcpy(wire + 100, record->signer_pk, 48);
  memcpy(wire + 148, record->locator, ZCODE_DHT_RECORD_PQ_LOCATOR_BYTES);
}

static bool pq_record_read(const uint8_t *wire,
                           struct zcode_dht_record_pq *record)
{
  if (memcmp(wire, pq_record_magic, 8) != 0) return false;
  if (wire[8] != 1) return false;
  if (wire[9] != ZCL_SLHDSA_ENV_SHAKE_192S) return false;
  record->record_kind = zcl_read_u16_le(wire + 10);
  memcpy(record->namespace_key, wire + 12, 32);
  memcpy(record->value_root, wire + 44, 32);
  record->sequence = zcl_read_u64_le(wire + 76);
  record->issued_at = zcl_read_u64_le(wire + 84);
  record->expires_at = zcl_read_u64_le(wire + 92);
  memcpy(record->signer_pk, wire + 100, 48);
  memcpy(record->locator, wire + 148, ZCODE_DHT_RECORD_PQ_LOCATOR_BYTES);
  return pq_record_shape(record);
}

static bool pq_record_signature_valid(const uint8_t *wire)
{
  return zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
      ZCODE_DHT_RECORD_PQ_DOMAIN, wire, ZCODE_DHT_RECORD_PQ_UNSIGNED_BYTES,
      wire + 100, ZCODE_DHT_RECORD_PQ_PUBLIC_KEY_BYTES,
      wire + ZCODE_DHT_RECORD_PQ_UNSIGNED_BYTES,
      ZCODE_DHT_RECORD_PQ_SIGNATURE_BYTES);
}

static bool pq_record_sign_publish(const struct zcode_dht_record_pq *record,
    const uint8_t *sk, uint8_t *out, size_t *out_len)
{
  uint8_t scratch[ZCODE_DHT_RECORD_PQ_WIRE_BYTES] = {0};
  size_t sig_len = 0;
  pq_record_write(record, scratch);
  bool valid = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
      ZCODE_DHT_RECORD_PQ_DOMAIN, scratch, ZCODE_DHT_RECORD_PQ_UNSIGNED_BYTES,
      sk, ZCODE_DHT_RECORD_PQ_SECRET_KEY_BYTES,
      scratch + ZCODE_DHT_RECORD_PQ_UNSIGNED_BYTES,
      ZCODE_DHT_RECORD_PQ_SIGNATURE_BYTES, &sig_len);
  if (valid) valid = sig_len == ZCODE_DHT_RECORD_PQ_SIGNATURE_BYTES;
  if (valid) valid = pq_record_signature_valid(scratch);
  if (valid) {
    memcpy(out, scratch, sizeof(scratch));
    *out_len = sizeof(scratch);
  }
  memory_cleanse(scratch, sizeof(scratch));
  return valid;
}

bool zcode_dht_record_pq_sign(const struct zcode_dht_record_pq *record,
    const uint8_t sk[ZCODE_DHT_RECORD_PQ_SECRET_KEY_BYTES],
    uint8_t *out, size_t capacity, size_t *out_len)
{
  if (!record || !sk || !out || !out_len) return false;
  if (capacity < ZCODE_DHT_RECORD_PQ_WIRE_BYTES) return false;
  const struct pq_record_span spans[] = {
      {record, sizeof(*record)}, {sk, ZCODE_DHT_RECORD_PQ_SECRET_KEY_BYTES},
      {out, capacity}, {out_len, sizeof(*out_len)}};
  if (!pq_record_disjoint(spans, 4)) return false;
  if (!pq_record_shape(record)) return false;
  if (!zcl_bytes_any_set(sk, ZCODE_DHT_RECORD_PQ_SECRET_KEY_BYTES)) return false;
  if (memcmp(record->signer_pk, sk + 48, 48) != 0) return false;
  return pq_record_sign_publish(record, sk, out, out_len);
}

bool zcode_dht_record_pq_verify(const uint8_t *wire, size_t wire_len,
    uint64_t now, const uint8_t expected_pk[ZCODE_DHT_RECORD_PQ_PUBLIC_KEY_BYTES],
    struct zcode_dht_record_pq *out)
{
  if (!wire || !out) return false;
  if (wire_len != ZCODE_DHT_RECORD_PQ_WIRE_BYTES) return false;
  const struct pq_record_span spans[] = {{wire, wire_len}, {out, sizeof(*out)},
      {expected_pk, expected_pk ? ZCODE_DHT_RECORD_PQ_PUBLIC_KEY_BYTES : 0}};
  if (!pq_record_disjoint(spans, 3)) return false;
  struct zcode_dht_record_pq parsed = {0};
  if (!pq_record_read(wire, &parsed)) return false;
  if (now < parsed.issued_at || now > parsed.expires_at) return false;
  if (expected_pk && memcmp(expected_pk, parsed.signer_pk, 48) != 0)
    return false;
  if (!pq_record_signature_valid(wire)) return false;
  *out = parsed;
  return true;
}

bool zcode_dht_record_pq_id(const uint8_t *wire, size_t wire_len, uint8_t out[32])
{
  if (!wire || !out) return false;
  if (wire_len != ZCODE_DHT_RECORD_PQ_WIRE_BYTES) return false;
  const struct pq_record_span spans[] = {{wire, wire_len}, {out, 32}};
  if (!pq_record_disjoint(spans, 2)) return false;
  struct zcode_dht_record_pq parsed = {0};
  if (!pq_record_read(wire, &parsed)) return false;
  if (!pq_record_signature_valid(wire)) return false;
  struct sha3_256_ctx hash;
  sha3_256_init(&hash);
  sha3_256_write(&hash, wire, wire_len);
  sha3_256_finalize(&hash, out);
  return true;
}

bool zcode_dht_record_pq_supersedes(const struct zcode_dht_record_pq *newer,
    const struct zcode_dht_record_pq *older)
{
  if (!newer || !older) return false;
  if (newer->record_kind != older->record_kind) return false;
  if (memcmp(newer->namespace_key, older->namespace_key, 32) != 0) return false;
  if (memcmp(newer->signer_pk, older->signer_pk, 48) != 0) return false;
  return newer->sequence > older->sequence;
}
