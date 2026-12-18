# zfacial

An allocation-free ISO C23 facial rig, speech estimator and gaze controller.
Apache-2.0. HASH_PQ_ONLY. All state and mesh buffers belong to the caller.

Start with a preset and replace individual action weights. Each sparse entry
adds a position and normal delta multiplied by its first weight. Supply a
second unit for a corrective product or ZFAC_AU_COUNT for a linear shape.
Keep weights in [0,1]. Invalid weights, indices or deltas reject the frame
before writing. Base and output may coincide. Keep morphs and pose separate
from output and use mesh values whose weighted sums fit in double. Normalize
normals after deformation if required by the renderer.

Zero-initialize one speech and gaze state per face. Supply normalized mono
float PCM in [-1,1] at 8–192 kHz, ideally in 20 ms frames (one second maximum).
Two low-pass energy estimates at 850 and 2800 Hz approximate vowel bands.
Residual energy estimates sibilance. The eight outputs are animation cues.
They cannot uniquely identify phonemes. A critically damped filter blends
the cues and snaps to silence within 1e-8. Invalid input resets to silence.

Pass the eye origin and world target in a frame facing +Z with +Y up and
+X right. Use positive steps of at most one second, preferably 1/60 s or
smaller to resolve blinks. Add head angles and relative eye angles in degrees.
The eyes counter-rotate during neck follow. Unreachable directions saturate.
Near directly behind, an established fixation retains its side within 10 degrees.
Coincident points or invalid steps leave state unchanged.

Build from this directory with the system math library.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zfacial.c -lm -o test_zfacial
./test_zfacial
cc -std=c23 -O2 -Iinclude src/*.c app/main.c -lm -o demo
./demo
```

The replay checksum uses FNV-1a over supplied bytes. Compare initialized
arrays with the same floating-point environment, math library and byte order.
It provides no authentication.
