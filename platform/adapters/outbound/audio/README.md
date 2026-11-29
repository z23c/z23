<!-- Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 -->
# Trusted-host PCM playback

`audio/playback.h` exposes version 1 of the worker-owned PCM playback
interface. The host supplies the player, controls device access and enforces
process isolation. Android implements playback with AAudio in
`apps/z23android/audio.c`. Its existing `audio.h` includes this shared header
and retains the Android capture interface. The optional trusted-host macOS
backend is implemented in `src/playback_macos.c`; it must be explicitly linked
by an app and is not part of the node. Its silent fake test is documented in
`tests/README.md`; device behavior requires separate qualification.

Compile the ABI fixture without opening a device, from the repository root:

```sh
cc -std=c23 -Wall -Wextra -Werror -pedantic -fsyntax-only \
  -Iplatform/adapters/outbound/audio/include -Iapps/z23android \
  platform/adapters/outbound/audio/tests/playback_abi.c
```

Use the host compiler's C23 spelling if it accepts `c2x` instead of `c23`.
