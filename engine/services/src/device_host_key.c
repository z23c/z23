/* purpose: Validate canonical SSH composite public-key bytes and derive representation roots. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/device_host_key.h"
#include "models/device_pairing.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"
#include "util/log_macros.h"
#include <string.h>

struct zcl_result device_host_key_root(uint32_t backend_profile, const uint8_t *blob,
    size_t length, uint8_t root[32])
{
    static const uint8_t algorithm[] = "ssh-mldsa44-ed25519";
    static const uint8_t domain[] = "Z23HOSTSSHKEY1";
    if (!blob || !root || length != DEVICE_HOST_KEY_BLOB_SIZE)
        LOG_RETURN(ZCL_ERR(-1, "Cannot read the SSH host key. Supply the key bytes, a root output buffer, and exactly 1371 key bytes."), "device_host_key", "Cannot read the SSH host key. Supply the key bytes, a root output buffer, and exactly 1371 key bytes.");
    if (backend_profile != DEVICE_PAIRING_HOST_OPENSSH_MLKEM768X25519_MLDSA44ED25519)
        LOG_RETURN(ZCL_ERR(-1, "This SSH host profile is not supported. Use the supported OpenSSH hybrid pairing profile."), "device_host_key", "This SSH host profile is not supported. Use the supported OpenSSH hybrid pairing profile.");
    if (zcl_read_u32_be(blob) != sizeof(algorithm) - 1 ||
        memcmp(blob + 4, algorithm, sizeof(algorithm) - 1) ||
        zcl_read_u32_be(blob + 4 + sizeof(algorithm) - 1) != 1344)
        LOG_RETURN(ZCL_ERR(-1, "The SSH host key has an unsupported format. Supply the plain ssh-mldsa44-ed25519 public-key bytes, without a certificate."), "device_host_key", "The SSH host key has an unsupported format. Supply the plain ssh-mldsa44-ed25519 public-key bytes, without a certificate.");
    uint8_t framing[8];
    zcl_write_u32_le(framing, backend_profile);
    zcl_write_u32_be(framing + 4, (uint32_t)length);
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, domain, sizeof(domain) - 1);
    sha3_256_write(&hash, framing, sizeof(framing));
    sha3_256_write(&hash, blob, length);
    sha3_256_finalize(&hash, root);
    return ZCL_OK;
}
