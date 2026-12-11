/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: return reclaimable Windows CRT and process heap pages to the OS. */
#include "platform/allocator_compat.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <malloc.h>
#include <windows.h>

void platform_allocator_release_free_pages(void)
{
    (void)_heapmin();
    (void)HeapCompact(GetProcessHeap(), 0);
}
#endif
