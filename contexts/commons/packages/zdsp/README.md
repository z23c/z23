# zdsp

Real-time digital signal processing for C23.

- In-place radix-2 Cooley-Tukey FFT and IFFT on `struct zdsp_cpx`
  (`N` a power of two, `N >= 2`). The inverse undoes the forward
  transform. Energy follows Parseval: time-domain energy equals
  frequency-domain energy divided by `N`.
- Periodic Rectangular, Hann, Hamming and Blackman windows with the
  coherent gain `sum(w) / N` (1, 0.5, 0.54 and 0.42).
- Audio EQ Cookbook biquads (low-pass, high-pass, band-pass, notch,
  peaking) in transposed Direct Form II, plus a magnitude probe in dB.
- Direct FIR, full convolution and full cross-correlation.
- Dominant-bin frequency from a spectrum.
- A fixed-capacity audio graph (`GAIN`, `BIQUAD`, `SUM`,
  `DELAY_FEEDBACK`). Topological render rejects a cycle of zero-delay
  nodes. A `DELAY_FEEDBACK` node with `delay_samples >= 1` may close a
  loop because its output is the sample already stored in the caller-owned
  delay line.

No heap allocation. Callers own every buffer, delay line and graph.
Invalid length, non-power-of-two size, non-positive Q, Nyquist or
out-of-band frequency, and non-finite samples return 0. Fresh output
buffers are zeroed on that failure. An in-place transform that fails
validation does not write.

## API

```c
#include <zdsp/zdsp.h>

zdsp_fft(x, n);
zdsp_ifft(x, n);
zdsp_window(ZDSP_WINDOW_HANN, w, n, &gain);
zdsp_biquad_design(&bq, ZDSP_BQ_LPF, 1000.0, 0.7071, 0.0, 48000.0);
zdsp_biquad_process(&bq, in, out, n);
zdsp_biquad_mag_db(&bq, 1000.0, 48000.0, &db);
zdsp_fir_process(coef, ncoef, in, out, n, state);
zdsp_convolve(a, na, b, nb, out);
zdsp_correlate(a, na, b, nb, out);
zdsp_spectral_peak(spec, n, 48000.0, &hz, &mag);

zdsp_graph_init(&g);
zdsp_graph_add_biquad(&g, -1, &bq, &id);
zdsp_graph_prepare(&g);
zdsp_graph_process(&g, in, out, n);
```

`zdsp_fnv1a64` is FNV-1a over caller bytes.

## CLI

`zdsp` runs the 48 kHz acceptance block (440 Hz + 1760 Hz, N = 1024),
the 1 kHz low-pass probe, and a gain/filter/delay graph, then prints
one FNV-1a-64 digest of the integer verdict. Exit 0 on success.

## License

Apache-2.0. See LICENSE.
