# zconc

Portable C23 queues for 32-bit values such as audio buffer indices, plus
a writer-priority sequence lock for small snapshots. Apache-2.0.
All storage belongs to the caller. Initialize once before sharing. Pass
valid pointers and keep queue storage private until all users stop.

## Queues

Supply a power of two from 2 through 2^31 and that many elements of
storage. Both queues use the entire ring. Failed pops leave output intact.

- **SPSC** uses a uint32_t array. Exactly one producer pushes and one
  consumer pops. Batches transfer a prefix and return its length, including
  zero on backpressure. Release stores publish completed batches and
  acquire loads observe the other side. Unsigned subtraction keeps occupancy
  valid across rollover. The algorithm is wait-free for fixed batch sizes
  on targets with bounded atomic loads and stores.
- **MPMC** uses a zconc_mpmc_slot array. One strong CAS reserves a ticket
  and a per-slot sequence publishes or recycles the value. A false result
  can mean full, empty, a stalled owner or a lost race. Retry later or drop
  work according to the pipeline budget. A suspended owner can stall FIFO
  progress. No attempt may span a full 64-bit ticket cycle.

ISO C permits internally locked atomics. Check atomic_is_lock_free on the
target before relying on hardware atomics in a real-time callback.

## Snapshots

Initialize a zconc_seqlock with zconc_seqlock_init. A successful
zconc_seqlock_write_begin makes the generation odd without waiting for
readers. A competing writer gets false. Finish with zconc_seqlock_write_end.
Use sequentially consistent atomic fields for **all** shared payload access.
Copying an ordinary struct concurrently would be a C data race.

```c
uint64_t start = zconc_seqlock_read_begin(&lock);
uint32_t a = atomic_load(&camera.x);
uint32_t b = atomic_load(&camera.y);
if (!zconc_seqlock_read_retry(&lock, start)) {
    render(a, b);
}
```

Discard odd or changed generations. Readers may starve under continuous
writes. Keep a previous snapshot for that case. One read must span fewer
than 2^63 completed writes.

## Build and run

```sh
cc -std=c23 -Iinclude src/zconc.c tests/test_zconc.c -o test_zconc
./test_zconc
cc -std=c23 -O2 -Iinclude src/zconc.c app/main.c -o bench_zconc
./bench_zconc
```

The single-thread benchmark passes 1,000,000 consecutive values through
both queues for 4,000,000 operations and checksum 499999500000. The CPU
time rate varies by host and is omitted when the clock is unavailable.
