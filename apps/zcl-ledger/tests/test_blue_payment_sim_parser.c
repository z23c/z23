/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#define main payment_sim_main
#include "../src/blue_payment_sim_cli.c"
#undef main
#undef NDEBUG
#include <assert.h>

int main(void) {
    static const char *const bad[] = {
        "-1", "+1", "99999999999999999999999", "123junk", "",
        "-0000001", "+0000001", " 0000001", "0x000001", "0000001 "
    };
    uint32_t branch = 42;
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        assert(!parse_branch(bad[i], &branch));
        assert(branch == 42);
    }
    assert(parse_branch("ffffffff", &branch) && branch == UINT32_MAX);
    assert(parse_branch("76B809BB", &branch) && branch == 0x76b809bb);
    assert(parse_branch("00000000", &branch) && branch == 0);
    puts("payment branch parser regressions passed");
    return 0;
}
