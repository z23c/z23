/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * crc32c — Castagnoli CRC-32C (polynomial 0x1EDC6F41), reflected form,
 * init 0xFFFFFFFF, final xor 0xFFFFFFFF.
 *
 * The immutable software table and streaming/combine primitives require no
 * runtime initialization, allocation or OS dependencies. Define
 * ZCL_CRC32C_PORTABLE_ONLY when compiling crc32c.c for standalone pure C23.
 * Native builds retain the existing self-checked hardware one-shot dispatch.
 *
 * Two on-disk formats depend on these exact bytes: the append-only event
 * log (storage/event_log.h) and LevelDB's block/record trailers
 * (storage/ldb_reader.h). Neither may ever see a second spelling of this
 * checksum, which is why it lives here instead of inside either reader.
 */
#ifndef ZCL_UTIL_CRC32C_H
#define ZCL_UTIL_CRC32C_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Finalized CRC state: fresh data starts at zero. No allocation or runtime
 * initialization. data must be readable for len bytes; NULL is valid at zero. */
uint32_t zcl_crc32c_extend(uint32_t init_crc, const void *data, size_t len);
uint32_t zcl_crc32c_mask(uint32_t crc);
uint32_t zcl_crc32c_unmask(uint32_t masked);

/* CRC(A || B) from finalized CRC(A), CRC(B), and byte length of B.
 * O(log len2), fixed stack space; len2 == 0 returns crc1. */
uint32_t zcl_crc32c_combine(uint32_t crc1, uint32_t crc2, uint64_t len2);

typedef struct { uint32_t crc; } zcl_crc32c_ctx_t;
/* NULL contexts are ignored; final(NULL) returns zero. */
void zcl_crc32c_init(zcl_crc32c_ctx_t *ctx);
void zcl_crc32c_update(zcl_crc32c_ctx_t *ctx, const void *data, size_t len);
uint32_t zcl_crc32c_final(const zcl_crc32c_ctx_t *ctx);

/* Fresh finalized CRC, equivalent to extend(0, data, len). */
uint32_t zcl_crc32c(const void *data, size_t len);

/* Compatibility alias for existing storage callers. */
uint32_t zcl_crc32c_sw(const void *data, size_t len);

/* Existing hardware diagnostics; false/"software-table" in portable mode. */
bool zcl_crc32c_hw_available(void);

const char *zcl_crc32c_impl_name(void);

#endif /* ZCL_UTIL_CRC32C_H */
