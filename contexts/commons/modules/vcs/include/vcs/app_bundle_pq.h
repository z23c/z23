/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: encode and authenticate Z23AB v1 manifest claims. */
#ifndef ZCL_VCS_APP_BUNDLE_PQ_H
#define ZCL_VCS_APP_BUNDLE_PQ_H

#include <stddef.h>
#include <stdint.h>
#include "slhdsa/slhdsa.h"

enum {
    appb_key_size = ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
    appb_secret_size = ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
    appb_sig_size = ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
    appb_header_size = 11,
    appb_body_max = 8192,
    appb_wire_max = appb_header_size + appb_body_max + appb_sig_size,
    appb_target_max = 16,
    appb_path_capacity = 1025,
    appb_axis_max = 4096,
    appb_pixel_max = 4194304,
    appb_rgba_max = 16777216
};

enum appb_status {
    appb_ok = 0,
    appb_argument = 1,
    appb_alias = 2,
    appb_capacity = 3,
    appb_frame = 4,
    appb_version = 5,
    appb_text = 6,
    appb_targets = 7,
    appb_path = 8,
    appb_profile = 9,
    appb_algorithm = 10,
    appb_key = 11,
    appb_pin = 12,
    appb_signature = 13
};

struct appb_target {
    char triple[64];
    uint8_t artifact[32];
};

struct appb_profile {
    uint8_t renderer[32], font[32];
    uint16_t width, height, scale_milli;
    char locale[32], theme[32];
    uint64_t unix_seconds;
};

struct appb_manifest {
    char name[64], version[64];
    uint16_t target_count;
    struct appb_target targets[appb_target_max];
    char entry_path[appb_path_capacity];
    uint8_t entry[32], package_root[32];
    uint16_t blobmerkle_version;
    uint8_t blobmerkle_root[32];
    uint16_t recipelock_version;
    uint8_t recipelock[32];
    char preview_path[appb_path_capacity];
    uint8_t preview[32];
    struct appb_profile profile;
    uint8_t publisher[appb_key_size];
};

struct appb_result {
    enum appb_status status;
    size_t bytes;
};

/* Every supplied span must be accessible for its stated length. Inputs
 * remain stable through the call. Outputs must be disjoint from inputs.
 *
 * Encode writes the complete signing input. Sign additionally appends the
 * fixed-size deterministic signature. On refusal bytes is zero; discard
 * partial output. Caller owns the secret and wipes it with memory_cleanse()
 * when finished.
 *
 * Decode checks canonicality of a complete envelope with a signature slot.
 * Authenticate additionally verifies the signature and independently supplied
 * SHA3-256("Z23AB.v1/publisher" || raw 48-byte publisher key) pin. The
 * 18-byte domain has no terminating NUL. Both publish out only on success.
 *
 * Success describes manifest claims only. Payload verification, renderer
 * admission and execution authority belong to downstream callers.
 *
 * Logical viewport dimensions are in pixels. Scale is in thousandths.
 * Physical axes are rounded up independently. The pixel and byte ceilings
 * apply to one physical RGBA8 surface. A renderer needs its own aggregate
 * allocation, execution-time and input-resource budgets. */
[[nodiscard]] struct appb_result appb_encode(
    const struct appb_manifest *, uint8_t *, size_t);
[[nodiscard]] struct appb_result appb_sign(
    const struct appb_manifest *, const uint8_t *secret, size_t secret_len,
    uint8_t *, size_t);
[[nodiscard]] enum appb_status appb_decode(
    const uint8_t *, size_t, struct appb_manifest *);
[[nodiscard]] enum appb_status appb_authenticate_manifest(
    const uint8_t *, size_t, const uint8_t *pin, size_t pin_len,
    struct appb_manifest *);

#endif
