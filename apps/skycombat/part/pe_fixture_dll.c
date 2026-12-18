/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Purpose: real MinGW DLL fixture source for test_pe_load (built only by x86_64-w64-mingw32-gcc). */
typedef int sky_pe_fixture_unit;
#if defined(_WIN32)
#if defined(SKY_PE_FIXTURE_KERNEL32)
__declspec(dllimport) unsigned long __stdcall GetTickCount(void);
#endif
struct zgm_manifest { unsigned abi, size; unsigned long (*tick)(void); };
static unsigned long fixture_tick(void)
{
#if defined(SKY_PE_FIXTURE_KERNEL32)
    return GetTickCount();
#else
    return 23u;
#endif
}
__declspec(dllexport) const struct zgm_manifest zgm_module_manifest = {1u, sizeof(struct zgm_manifest), fixture_tick};
int __stdcall DllMain(void *instance, unsigned long reason, void *reserved);
int __stdcall DllMain(void *instance, unsigned long reason, void *reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return 1;
}
#endif
