/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: encode and authenticate Z23AB v1 manifest claims. */
#ifndef ZCL_VCS_APP_BUNDLE_PQ_H
#define ZCL_VCS_APP_BUNDLE_PQ_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "slhdsa/slhdsa.h"

enum {
    appb_key_size = ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
    appb_secret_size = ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
    appb_sig_size = ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
    appb_share_seal_size = appb_key_size + appb_sig_size,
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
    appb_signature = 13,
    appb_repro_divergence = 14,
    appb_repro_binding = 15,
    appb_repro_time = 16,
    appb_repro_duplicate = 17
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

/* A package share seal is the public key followed by the deterministic
 * signature over the preceding container bytes. It uses a separate domain
 * from the GUI manifest. Verification returns the same publisher identifier
 * as the manifest codec, for comparison with an independently trusted pin. */
void appb_publisher_fingerprint(const uint8_t key[appb_key_size],
                                uint8_t fingerprint[32]);
[[nodiscard]] bool appb_share_seal(uint8_t *wire, size_t len,
                                   const uint8_t secret[appb_secret_size]);
[[nodiscard]] bool appb_share_verify(const uint8_t *wire, size_t len,
                                     uint8_t fingerprint[32]);

/* Reproduction claims authenticate assertions, never execution authority.
 * Distinct keys do not prove independent operators. Pin operator-controlled
 * keys through allowlist when independence matters; an empty list permits any
 * signer. All supplied evidence is checked, even after the quorum is reached.
 * Fixed wire: "Z23RA" || 1 || source || recipe || artifact || target-id (1..3)
 * || signer || le64(issued) || le64(expires) || envelope signature.
 * Times are inclusive Unix seconds; issued must not exceed expires.
 * Outputs must be disjoint from all inputs; refusal leaves decoded outputs
 * untouched and returns bytes=0. Caller cleanses secret storage. */
enum {
    app_repro_body_size = 167,
    app_repro_wire_size = app_repro_body_size + appb_sig_size,
    app_repro_max_items = 64,
    app_repro_json_size = 2 * app_repro_wire_size + 48
};
struct app_repro_tuple {
    uint8_t source_root[32], build_recipe_hash[32], artifact_sha3[32];
    char target[16]; /* linux-x86_64, darwin-arm64, windows-x86_64 */
};
struct app_repro_attestation {
    struct app_repro_tuple tuple;
    uint8_t signer[appb_key_size];
    uint64_t issued, expires;
};
struct app_repro_wire { const uint8_t *data; size_t size; };
struct app_repro_policy {
    struct app_repro_tuple expected;
    size_t minimum;
    const uint8_t (*allowlist)[appb_key_size];
    size_t allowlist_count;
};
[[nodiscard]] struct appb_result app_repro_encode(
    const struct app_repro_attestation *, uint8_t *, size_t);
[[nodiscard]] struct appb_result app_repro_sign(
    const struct app_repro_attestation *, const uint8_t *, size_t, uint8_t *, size_t);
[[nodiscard]] enum appb_status app_repro_decode(
    const uint8_t *, size_t, struct app_repro_attestation *);
[[nodiscard]] enum appb_status app_repro_verify(
    const uint8_t *, size_t, uint64_t now, struct app_repro_attestation *);
[[nodiscard]] enum appb_status app_repro_quorum(
    const struct app_repro_policy *, const struct app_repro_wire *, size_t,
    uint64_t now);
/* Explicit mapping chooses GNU Linux, Apple ARM64 and Windows MSVC triples.
 * The caller authenticates the manifest before deriving this expected tuple. */
[[nodiscard]] enum appb_status appb_repro_tuple(
    const struct appb_manifest *, const char *target, struct app_repro_tuple *);
/* Exact JSON schema {"schema":"zcl.app_repro.v1","wire":"<lower hex>"}.
 * No whitespace, alternate spellings, duplicate/unknown fields or trailing data.
 * Format accepts only a canonical complete wire; parse does not authenticate. */
[[nodiscard]] struct appb_result app_repro_json_format(
    const uint8_t *, size_t, char *, size_t);
[[nodiscard]] struct appb_result app_repro_json_parse(
    const char *, size_t, uint8_t *, size_t);
#endif
