# Noise transport

Start with the [transport interface](../../../core/modules/net/include/net/noise_transport.h). The [transport tests](../../../tests/harness/src/test_noise_transport.c) cover the implementation. The [parity tests](../../../tests/harness/src/test_noise_transport_parity.c) check the boundary with the existing peer protocol.

For the design rationale, read the [protocol reference](../secure-transport-design.md). The [original Phase 1 proposal](https://github.com/z23c/z23/blob/4e3c0eaea01f013fd4b604a0413b55d5b3ea8d3d/docs/work/os/A4-noise-transport-p1.md) preserves the proposed APIs and rollout sequence. Check the selected build and node for current rollout status.
