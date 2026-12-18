# zgamestarter

Build the generator from this directory with a C23 compiler.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -o zgamestarter
./zgamestarter list
./zgamestarter info 3d-sandbox
./zgamestarter new demo --name=demo --template=3d-sandbox
cd demo && make test && make run
```

Choose `3d-sandbox` for jumping and camera control, `arcade-physics` for
elastic collisions, `vehicle-flight` for steering and lift, or `p2p-room`
for local prediction and delayed peer updates. Each headless demo emits
120 JSON frames by default. Try `./game --ticks=3` to see the first three.
Add rendering, input or transport around the fixed simulation step.
The asset URIs are examples and no downloads occur.

Use `list --json` for tooling. Names match `[a-z0-9][a-z0-9_-]{0,47}`.
Supply a new or empty directory under a trusted, existing parent. Avoid
parent references and links. Directory handling uses descriptor-relative
operations on POSIX and pinned local drive paths on Windows (short paths
in the active code page). Use a make environment with a shell and rm.
An interrupted write may leave a partial project. Inspect it before retrying.

From the package directory, run the tests including generated builds with

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zgamestarter.c -o test-starters
ZGS_TEST_COMPILE_STARTERS=1 ./test-starters
```
