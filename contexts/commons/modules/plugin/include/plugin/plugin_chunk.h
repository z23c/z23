/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: content-addressed plugin images and verified local assembly. */
#ifndef ZCL_PLUGIN_CHUNK_H
#define ZCL_PLUGIN_CHUNK_H

#include "factoryproof/factoryproof.h"
#include "mmb/mmb_generic.h"
#include "plugin/plugin_store.h"

enum { PLUGIN_CHUNK_MIN = 4096, PLUGIN_CHUNK_DEFAULT = 65536, PLUGIN_CHUNK_DEPS = 16 };

enum plugin_chunk_status {
    PC_OK, PC_INVALID, PC_CAPACITY, PC_IO, PC_MISSING, PC_LENGTH, PC_CORRUPT,
    PC_ROOT, PC_MMB, PC_SIGNATURE, PC_SELF_AUDIT, PC_FAMILY, PC_POLICY
};

struct plugin_chunk_capsule {
    char name[PLUGIN_NAME_MAX + 1], version[PLUGIN_VERSION_MAX + 1], target_arch[16];
    uint32_t abi_version;
    uint64_t capabilities_mask, total_bytes;
    uint32_t chunk_size, chunk_count;
    uint8_t binary_chunk_root[32], source_root[32];
    uint32_t dep_count;
    uint8_t dep_roots[PLUGIN_CHUNK_DEPS][32];
};

/* Supply metadata and chunk_size (zero selects 64 KiB). Both packers fill
 * total_bytes, chunk_size, chunk_count, binary_chunk_root and caller-owned
 * hashes in image order. Capacity is in rows. Only consume outputs on PC_OK. */
enum plugin_chunk_status plugin_chunk_pack_bytes(const char *store, const void *data,
    size_t len, struct plugin_chunk_capsule *capsule, uint8_t (*hashes)[32], size_t capacity);
enum plugin_chunk_status plugin_chunk_pack_file(const char *store, const char *path,
    struct plugin_chunk_capsule *capsule, uint8_t (*hashes)[32], size_t capacity);

/* SHA3-256 of the NUL-terminated domain z23.plugin.chunk.capsule.v1,
 * then fields in declaration order. Strings include their first NUL, integers
 * are little endian and only dep_count ordered digest rows are included. */
bool plugin_chunk_capsule_hash(const struct plugin_chunk_capsule *capsule, uint8_t root[32]);
/* Caller supplies proof storage. Consistency has count zero at genesis. */
enum plugin_chunk_status plugin_chunk_mmb_append(struct zcl_mmb_tree *tree,
    const struct plugin_chunk_capsule *capsule, struct zcl_mmb_proof *proof,
    struct zcl_mmb_consistency *consistency, uint8_t root[32]);

/* Reports absent or damaged positions. On PC_CAPACITY, *needed is still exact. */
enum plugin_chunk_status plugin_chunk_missing(const char *store, const uint8_t (*hashes)[32],
    size_t count, uint32_t *indices, size_t capacity, size_t *needed);

struct plugin_chunk_admission {
    const struct fproof_policy *policy; /* trusted pins, base, gate, quorum and both roots */
    struct fproof_wire candidate;
    const struct fproof_wire *evidence;
    size_t evidence_count;
    const struct zcl_mmb_proof *proof;
    const uint8_t *trusted_mmb_root;
};

/* Authenticate the advertised hash list before fetching a delta. This
 * verifies no local bytes and grants no permission to execute them. */
enum plugin_chunk_status plugin_chunk_verify_manifest(const struct plugin_chunk_capsule *capsule,
    const uint8_t (*hashes)[32], size_t count, const struct plugin_chunk_admission *admission);

/* Use owner-controlled directories. Output is replaced only after every
 * verified chunk has been written to a private, non-executable sibling. */
enum plugin_chunk_status plugin_chunk_admit_and_reassemble(const char *store,
    const struct plugin_chunk_capsule *capsule, const uint8_t (*hashes)[32],
    size_t count, const struct plugin_chunk_admission *admission, const char *output);
#endif
