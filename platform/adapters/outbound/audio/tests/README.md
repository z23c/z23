<!-- Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 -->
# Silent macOS playback contract test

This fake replaces every AudioQueue operation and never opens a device. It uses
an actual serial dispatch queue for callbacks. Run through the host build
admission rail from a checkout containing the playback header and adapter:

```sh
devbuild --wait sh -c '
  xcrun clang -std=c23 -fblocks -Wall -Wextra -Werror -pedantic \
    -D_POSIX_C_SOURCE=200809L -DZAPP_AUDIO_TESTING \
    -Iplatform/adapters/outbound/audio/include \
    -Iplatform/modules/platform/include -Iplatform/modules/util/include -Iplatform/modules/base/include \
    platform/adapters/outbound/audio/src/playback_macos.c \
    platform/adapters/outbound/audio/tests/playback_macos_fake.c \
    platform/modules/platform/src/clock.c \
    platform/modules/base/src/safe_alloc.c \
    -o "$1" && "$1"
' sh /absolute/path/to/disposable-test-binary
```

The production implementation requires the system AudioToolbox framework and
`-fblocks`. The fake tests buffer bounds, cancellation, exact PCM including zero samples and short fragments,
drain, enqueue failure and delayed drain, and failure disposal under the documented no-further-callback contract.
It does not prove behavior with a physical output device.

For an app-owned macOS build, add `platform/adapters/outbound/audio/src/playback_macos.c`
to the app's own source list, add `-Iplatform/adapters/outbound/audio/include -fblocks`
to its compile flags, include `platform/modules/platform/include` and
`platform/modules/util/include`, `platform/modules/base/include`, compile `platform/modules/platform/src/clock.c` and `platform/modules/base/src/safe_alloc.c`,
and link with `-framework AudioToolbox`. This optional
backend adds no node or app registry entry.
