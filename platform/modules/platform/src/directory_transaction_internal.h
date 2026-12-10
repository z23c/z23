/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Share directory transaction internals with retained-child bootstrap. */
#ifndef ZCL_PLATFORM_DIRECTORY_TRANSACTION_INTERNAL_H
#define ZCL_PLATFORM_DIRECTORY_TRANSACTION_INTERNAL_H

#include "platform/directory_transaction.h"

bool platform_directory_valid_leaf(const char *leaf);

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winternl.h>

#ifndef FILE_OPEN
#define FILE_OPEN 1u
#define FILE_CREATE 2u
#define FILE_OPEN_IF 3u
#endif
#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE 0x40u
#define FILE_OPEN_REPARSE_POINT 0x00200000u
#define FILE_SYNCHRONOUS_IO_NONALERT 0x20u
#define FILE_DIRECTORY_FILE 0x1u
#endif

typedef NTSTATUS (NTAPI *nt_create_file_fn)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

nt_create_file_fn platform_directory_resolve_nt_create_file(void);
enum platform_directory_result platform_directory_nt_result(NTSTATUS status);
bool platform_directory_wide_leaf(const char *leaf, wchar_t out[260], UNICODE_STRING *name);
#else
enum platform_directory_result platform_directory_open_child_at(
    int parent, const char *leaf, bool create, struct platform_directory_transaction *child);
#endif
#endif
