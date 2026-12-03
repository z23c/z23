/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: standalone Windows entry for the production GUI backend contract
 * matrix. */
#include <stdio.h>
int test_gui_backend_contract(void);
int main(void)
{
    int failures = test_gui_backend_contract();
    printf("gui_backend_contract: %s\n", failures ? "FAIL" : "PASS");
    return failures ? 1 : 0;
}
