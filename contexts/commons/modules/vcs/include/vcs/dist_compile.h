/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: portable cross-host identities for distributed C23 compilation
 * (toolchain fingerprint, fail-closed flag allowlist, cache key, receipt
 * preimage) with zero local filesystem paths in any digest. */
#ifndef ZCL_VCS_DIST_COMPILE_H
#define ZCL_VCS_DIST_COMPILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Path-free portable toolchain identity. Two hosts whose cc/cc1/as bytes
 * and target triple agree produce the EXACT same fingerprint even when the
 * binaries live at different paths; differing bytes never collide. Zeros
 * in backend_sha3/assembler_sha3 mean "integrated into the driver" (clang
 * with integrated as, or a single-file toolchain), which is itself part of
 * the identity. */
struct vcs_dist_toolchain_id {
    char target_triple[64];     /* e.g. "x86_64-linux-gnu" */
    uint8_t driver_sha3[32];    /* SHA3-256 of compiler driver binary bytes */
    uint8_t backend_sha3[32];   /* SHA3-256 of cc1/clang backend bytes (or zeros) */
    uint8_t assembler_sha3[32]; /* SHA3-256 of as bytes (or zeros) */
    uint8_t abi_digest[32];     /* SHA3-256 of canonical version + ABI probe */
};

/* out_fp = SHA3-256("z23.distcc.toolchain.v1\0" || target_triple
 * (8-byte LE length prefix) || driver_sha3 || backend_sha3 ||
 * assembler_sha3 || abi_digest). Refuses NULL id/out, an empty or
 * non-NUL-terminated target_triple, or an all-zero driver_sha3. */
bool vcs_dist_toolchain_fingerprint(const struct vcs_dist_toolchain_id *id,
                                    uint8_t out_fp[32]);

/* Post-preprocessing C23 compile flag allowlist. Accepts ONLY pure
 * codegen/diagnostics flags: -std=c23/c2x/gnu23, -O tiers, -g tiers,
 * -W family, -f hardening/codegen flags, -ffile-prefix-map=OLD=NEW,
 * -frandom-seed=, -march=/-mtune=/-mcpu= plus fixed -m tokens, -pthread,
 * -pipe. Fail-closed: anything carrying a path, macro, plugin, spec,
 * response file, linker/assembler/preprocessor passthrough, output name,
 * or one non-ASCII/control character is refused. */
bool vcs_dist_flag_allowed(const char *flag);

enum {
    VCS_DIST_MAX_FLAGS = 96,
    VCS_DIST_FLAG_MAX_LEN = 256,
    VCS_DIST_FLAGS_TEXT_MAX = 8192,
};

/* Validate every flag, serialize them newline-terminated (one '\n' after
 * each flag) into out_buf (NUL-terminated for callers), and set
 * out_flags_sha3 = SHA3-256("z23.distcc.flags.v1\0" || canonical_bytes).
 * Fails closed on a NULL array with a nonzero count, count over
 * VCS_DIST_MAX_FLAGS, any disallowed flag, or a serialization that does
 * not fit out_cap or VCS_DIST_FLAGS_TEXT_MAX. */
bool vcs_dist_flags_canonicalize(const char *const *flags, size_t count,
                                 char *out_buf, size_t out_cap,
                                 size_t *out_len, uint8_t out_flags_sha3[32]);

/* Parse a newline-separated flag file buffer. Blank lines are tolerated
 * (the digest is over the canonical form, not the raw bytes); every other
 * line is validated through vcs_dist_flag_allowed and copied into
 * out_flags. Refuses a disallowed flag, a line at or over
 * VCS_DIST_FLAG_MAX_LEN, more than VCS_DIST_MAX_FLAGS flags, a buffer
 * over VCS_DIST_FLAGS_TEXT_MAX, or NULL outputs. */
bool vcs_dist_flags_parse_file_buf(const char *buf, size_t len,
                                   char out_flags[VCS_DIST_MAX_FLAGS][VCS_DIST_FLAG_MAX_LEN],
                                   size_t *out_count,
                                   uint8_t out_flags_sha3[32]);

/* Distributed compile cache identity: toolchain fingerprint, canonical
 * flags digest, preprocessed TU digest. out_cache_key = SHA3-256(
 * "z23.distcc.cachekey.v1\0" || toolchain_fp || flags_sha3 ||
 * preproc_sha3). */
struct vcs_dist_compile_key {
    uint8_t toolchain_fp[32];
    uint8_t flags_sha3[32];
    uint8_t preproc_sha3[32];
};

bool vcs_dist_compile_cache_key(const struct vcs_dist_compile_key *k,
                                uint8_t out_cache_key[32]);

/* Signed execution evidence for one confined TU compile. The digest is a
 * canonical little-endian preimage over every field except signature
 * (uint32 version, int32 exit_code, uint64 elapsed_ms, uint64
 * object_bytes, uint32 confinement_mask, then the six 32-byte fields),
 * SHA3-256("z23.distcc.receipt.v1\0" || preimage). */
struct vcs_dist_compile_receipt_v1 {
    uint32_t version;
    int32_t exit_code;
    uint64_t elapsed_ms;
    uint64_t object_bytes;
    uint32_t confinement_mask;
    uint8_t toolchain_fp[32];
    uint8_t flags_sha3[32];
    uint8_t preproc_sha3[32];
    uint8_t object_sha3[32];
    uint8_t stderr_sha3[32];
    uint8_t worker_pubkey[32];
    uint8_t signature[64];
};

bool vcs_dist_compile_receipt_digest(
    const struct vcs_dist_compile_receipt_v1 *r, uint8_t out_digest[32]);

#endif /* ZCL_VCS_DIST_COMPILE_H */
