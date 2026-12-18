# zlatencywatch

Z23 deployment latency watchdog for native tooling and skycombat. Link the
three source files with a caller-maintained watch per comparable receipt
stream. Use `zlw_init`, feed `zlw_ingest_sample` or `zlw_ingest_jsonl_line`,
inspect `zlw_analyze`, and drain `zlw_emit_work_cards` into the caller's native
work intake. Store the watch in caller-owned memory, serialize access to it,
and drain promptly. A frame loop can record timing and hand receipts to its
telemetry consumer for analysis and filing.

| Stage | JSONL key | Budget |
| --- | --- | ---: |
| Request acknowledgment | `request_ack_us` | 50 ms |
| Preview | `preview_us` | 50 ms |
| Code generation | `codegen_us` | 40 s |
| Compile | `compile_us` | 150 ms |
| Link | `link_us` | 50 ms |
| Delivery | `delivery_us` | 75 ms |
| Shadow verification | `shadow_verify_us` | 100 ms |
| Frame swap | `frame_swap_us` or `swap_us` | 200 µs |
| Amortized R1 proof | `r1_proof_us` or `proof_us` | 60 s |

Receipts are flat JSON objects, one per line, up to 16,384 bytes including the
optional terminator. Recognized fields take unsigned 64-bit decimal integers.
A missing field skips that measurement and its alert counters. Zero is an
observation. When a producer uses zero for a stage it skipped, omit that field
during normalization. Unknown scalar metadata is accepted. Malformed rows,
ambiguous aliases and repeated metric fields are rejected before state
changes. Extract nested devloop receipt objects before passing them in.
Normalize signed proof receipt milliseconds at the caller after validating
the receipt and checking the conversion. `activation_us`, `total_us` and the
native receipt's build-only `build_total_us` have separate rolling profiles.
The caller can use `rollback_count` for per-receipt
counts or supply deltas from a cumulative producer.

Percentiles use nearest rank. The rolling mean rounds down. The baseline
trains on in-budget observations and rolls forward with healthy samples. Once
trained, it excludes samples above 120% of baseline p95 and freezes while
current p95 exceeds the budget or drift threshold. A budget breach fires
when current p95 exceeds the stage budget. Drift requires current p95 above
120% of baseline p95 for `min_samples` consecutive stage observations.
A swap above 200 µs, frame p99 above 25,000 µs, or a positive rollback count
immediately creates a P0 proposal. The card's `trigger_value` is the count for
rollback and microseconds for all other causes.

Each stage and cause has a stable key. A proposal latches until
`recovery_samples` consecutive healthy observations and remains subject to
`cooldown_samples` from its trigger. A pending proposal survives recovery
until drained. The JSON formatter uses a fixed six-place ratio or `null`
when the baseline is zero. Proposals carry the stage, cause, severity, owner
and replay command. Consumers apply their own native task intake policy.

From the package directory, build the demo and test with an ISO C23 compiler.

```sh
cc -std=c23 -Wall -Wextra -Werror -Iinclude src/*.c app/main.c -o zlatencywatch-demo
cc -std=c23 -Wall -Wextra -Werror -Iinclude src/*.c tests/test_zlatencywatch.c -o zlatencywatch-test
./zlatencywatch-test
./zlatencywatch-demo
./zlatencywatch-demo --replay < receipts.jsonl
```

The demo checks exact percentiles over 64 ordinary receipts, holds a 35%
link regression, injects one 310 µs swap spike, and checks that both alerts
recover. Its FNV-1a digest covers emitted card JSON lines. To replay a card,
put the original normalized stream in `receipts.jsonl` in ingestion order.
The demo uses `ZLW_DEFAULT_CONFIG` for replay.
