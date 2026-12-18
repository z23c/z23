/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontract/zcontract.h"

#include <stdio.h>

int main(void)
{
    char description[256];
    enum zcontract_err result = zcontract_describe_json(description, sizeof description);
    if (result != ZCONTRACT_OK) {
        fprintf(stderr, "zcontract: %s\n", zcontract_err_str(result));
        return 1;
    }
    return puts(description) == EOF;
}
