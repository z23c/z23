# Session isolation on Linux

For a user-namespace refusal on Ubuntu, use the [AppArmor guide](../../platform/packaging/linux/apparmor/README.md). Creating a namespace alone does not establish that the worker can write its user-ID map.

Inspect the [sandbox interface](../../platform/modules/platform/include/platform/os_sandbox.h) and [sandbox tests](../../tests/harness/src/test_os_sandbox.c) for the isolation mechanism. Check the target host before using it for protected sessions.

The [original six probes and their correction](https://github.com/z23c/z23/blob/c83a0bb58f3e405167b96e7de2f7dcc04f29732b/docs/work/session-substrate-probes.md) describe two environments. The initial probe created a namespace. The later check also tested the user-ID map write. Probes 3 and 4 measured seccomp and Landlock. Probe 6 inspected a historical Tor API. See the [current onion stream interface](../../core/modules/net/include/net/onion_stream.h). Verify each route on the target nodes.
