# ztensor

Isolated C23 package for deterministic CPU tensor math, quantized matvec,
local attention primitives, and a BT.709 RGBA8 / YUV420p frame path.

Buffers are caller-owned. The library does not allocate. A false return
leaves outputs unchanged, except a full frame ring, which counts the
dropped frame and keeps the frames already stored.

## Pieces

- `ztensor_gemm_f32` — 32×32 tiled FP32 GEMM, double inner sums.
- `ztensor_quantize_i8_row`, `ztensor_q8_matvec` — symmetric int8 rows
  and an int32 dot widened back to float.
- `ztensor_rmsnorm`, `ztensor_softmax`, `ztensor_silu_mul`, `ztensor_rope_apply`,
  `ztensor_causal_attention_head` — single-head inference primitives.
- `zmedia_rgba_to_yuv420p`, `zmedia_yuv420p_to_rgba` — full-range BT.709
  in Q16 fixed point. Width and height are even and at least 2.
- `zmedia_frame_ring` — timestamped metadata ring. PTS values are
  strictly increasing. A full ring increments `drop_count`.

## Build

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  src/ztensor.c tests/test_ztensor.c -lm -o test_ztensor
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  src/ztensor.c app/main.c -lm -o ztensor
./ztensor selftest
```

## License

Apache-2.0. See `LICENSE`.
