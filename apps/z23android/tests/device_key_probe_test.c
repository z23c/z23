/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <string.h>
#include "../device_key_probe.c"

static void detail_capacity(size_t cap, bool other_cipher)
{
    unsigned char guarded[258];
    char expected[256];
    memset(guarded, 0xa5, sizeof(guarded));
    snprintf(expected, sizeof(expected), "accepted=0 auth_required=1 keystore_code=-26%s exception=refused",
             other_cipher ? " authenticated_cipher_ok=1" : "");
    misuse_detail((char *)guarded + 1, cap, false, true, -26, other_cipher, true, "refused");
    assert(guarded[0] == 0xa5);
    for (size_t i = cap + 1; i < sizeof(guarded); ++i) assert(guarded[i] == 0xa5);
    if (!cap) return;
    size_t kept = strlen(expected) < cap ? strlen(expected) : cap - 1;
    assert(!memcmp(guarded + 1, expected, kept));
    assert(guarded[kept + 1] == 0);
}

int main(void)
{
    const size_t caps[] = {0, 1, 8, 16, 49, 75, 256};
    for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); ++i) {
        detail_capacity(caps[i], false);
        detail_capacity(caps[i], true);
    }
    misuse_detail(NULL, 0, false, true, -26, true, true, "refused");
    puts("device key probe detail tests passed");
    return 0;
}
