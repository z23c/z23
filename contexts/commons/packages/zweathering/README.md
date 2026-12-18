# zweathering

Procedural material weathering masks in ISO C23. The package builds tileable
crack networks, gravity-biased water stains, crevice rust, directional
micro-scratches, and a PBR albedo / roughness / metallic / normal composite.

Buffers are caller-owned. The library allocates nothing. `zwth_digest`
commits output bytes to a 32-byte deterministic digest.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/*.c app/main.c -lm -o zweathering
```
