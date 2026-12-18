/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Purpose: admit PE32+ x86-64 gameplay DLLs and stage immutable shadow generations. */
#ifndef SKY_PE_LOAD_H
#define SKY_PE_LOAD_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum sky_pe_verdict {
    SKY_PE_OK, SKY_PE_ERR_ARGUMENT, SKY_PE_ERR_TRUNCATED, SKY_PE_ERR_DOS_HEADER,
    SKY_PE_ERR_SIGNATURE, SKY_PE_ERR_MACHINE, SKY_PE_ERR_NOT_DLL, SKY_PE_ERR_OPTIONAL_HEADER,
    SKY_PE_ERR_SECTION, SKY_PE_ERR_WRITE_EXECUTE, SKY_PE_ERR_ENTRY_POINT,
    SKY_PE_ERR_IMPORT_MALFORMED, SKY_PE_ERR_IMPORT_FORBIDDEN, SKY_PE_ERR_IMPORT_ORDINAL,
    SKY_PE_ERR_DELAY_IMPORT, SKY_PE_ERR_EXPORT_MALFORMED, SKY_PE_ERR_EXPORT_MISSING,
    SKY_PE_ERR_EXPORT_FORWARDED, SKY_PE_ERR_MODULE_NAME, SKY_PE_ERR_PATH, SKY_PE_ERR_EXISTS,
    SKY_PE_ERR_IO, SKY_PE_ERR_FENCE, SKY_PE_ERR_UNSUPPORTED_HOST, SKY_PE_ERR_LOAD,
    SKY_PE_ERR_SYMBOL, SKY_PE_ERR_UNLOAD
};

/* Refuse every import directory entry, KERNEL32.dll included. */
#define SKY_PE_REQUIRE_ZERO_IMPORTS 1u
#define SKY_PE_DEFAULT_ENTRY "zgm_module_manifest"
#define SKY_PE_MAX_BYTES (64u * 1024u * 1024u)
#define SKY_PE_PATH_MAX 1024u
#define SKY_PE_MODULE_NAME_MAX 64u

struct sky_pe_report {
    uint32_t sections, import_dlls, import_functions, export_rva, image_size;
};

/* Fail-closed admission of an in-memory PE32+ AMD64 DLL. Checks DOS/PE/COFF
 * and optional headers (file alignment >= 0x200, section alignment >= 0x1000),
 * aligned, sorted, non-overlapping in-image sections, W^X per section (and
 * no shared sections), an entry point inside executable code, an import
 * table naming only KERNEL32.dll by name (none at all with
 * SKY_PE_REQUIRE_ZERO_IMPORTS; ordinals, delay imports and truncation are
 * refused) and a non-forwarded export named `symbol` in a strictly sorted
 * name table (NULL selects SKY_PE_DEFAULT_ENTRY). Pure byte inspection:
 * identical on every host.
 * The allowlist bounds static linkage only; KERNEL32 itself can load more
 * code, so admission is not a sandbox and native code still needs trust. */
enum sky_pe_verdict sky_pe_validate(const uint8_t *bytes, size_t length, const char *symbol,
                                    unsigned flags, struct sky_pe_report *report);
const char *sky_pe_verdict_name(enum sky_pe_verdict verdict);

/* "<dir><sep><module>_gen<N>_<8 hex of digest>.dll"; sep is '\\' on Windows.
 * Module names are 1..64 of [A-Za-z0-9_-]; generation 0 is refused. */
enum sky_pe_verdict sky_pe_shadow_path(char *out, size_t cap, const char *dir,
                                       const char *module, uint64_t generation,
                                       const uint8_t digest[32]);

struct sky_pe_stage {
    const char *dir, *module, *symbol;
    uint64_t generation;
    const uint8_t *digest;    /* caller's 32-byte SHA-256 of bytes; names the file, not re-hashed */
    const uint8_t *bytes;
    size_t length;
    unsigned flags;
};
/* One stager per (module, generation): callers serialize staging. Validates the
 * bytes, removes a stale "<path>.tmp", writes it exclusively, then publishes it under
 * the generation path without ever replacing an existing file (EXISTS). */
enum sky_pe_verdict sky_pe_stage_shadow(const struct sky_pe_stage *stage, char *path, size_t cap);

typedef void (*sky_pe_entry_fn)(void);
struct sky_pe_module {
    void *handle;
    sky_pe_entry_fn entry;
    char path[SKY_PE_PATH_MAX];
};
/* Re-validates the staged file while holding it write-denied, then on Windows
 * LoadLibraryExW(DLL_LOAD_DIR|SYSTEM32) and GetProcAddress(symbol). Other hosts
 * run the same file admission and then return SKY_PE_ERR_UNSUPPORTED_HOST. */
enum sky_pe_verdict sky_pe_load_shadow(const char *path, const char *symbol, unsigned flags,
                                       struct sky_pe_module *out);
/* Refuses (FENCE) until the caller has drained every frame and GPU submission
 * that may reference the module, then FreeLibrary and best-effort deletion of
 * the retired shadow file. The module is cleared only on success. */
enum sky_pe_verdict sky_pe_unload_shadow(struct sky_pe_module *module, bool drain_fenced);
#endif
