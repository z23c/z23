# zgpuplat

Portable ISO C23 reference contract, Apache-2.0, HASH_PQ_ONLY. All mutable
storage belongs to the caller. Profiles are conservative simulation inputs.
No driver calls, device discovery or hardware performance claims are involved.

```sh
cc -std=c23 -O2 -Iinclude src/*.c app/main.c -o zgpuplat
./zgpuplat
cc -std=c23 -O2 -Iinclude src/*.c tests/test_zgpuplat.c -o test_zgpuplat
./test_zgpuplat
```

Use a right-handed camera looking down negative Z and Y-up canonical clip
space with unit reversed depth. Adapt once per profile. Project finite
in-frustum points with positive clip W. Output is continuous top-left pixel
coordinates including viewport edges. Projection does no clipping. Inputs
and outputs must occupy separate storage. Failed calls preserve outputs.

Zero-initialize streams and queues. Encode one BEGIN, bindings and optional
pushes in four-byte units, at least one DRAW with a binding, then END. Each BIND replaces one
slot. Submit validates the entire stream against every profile and reserves
a frame serial. Advance completed only after observing a completion fence.
Retry a full queue after completion. Device submission remains caller-owned.

Start at zgpl_full(). Supply elapsed GPU milliseconds, positive frame budget
and normalized pressure once per frame. Divide percent by 100 for linear
scale. Tiers range from 0 to 3 with larger values buying more detail.
Thermal pressure above 0.85 immediately limits scale to 65% and both tiers
to 1 or lower until pressure falls below 0.70. Ordinary changes wait two
intervening frames. Jitter is smoothed by a quarter-weight moving average
of load; a step above 15% of budget replaces it at once. Scale drops when
smoothed load exceeds budget. It rises after three frames in which the next
step is predicted below 99% of budget less six mean deviations.
Recovery assumes pixel cost scales with area. Fixed
work exceeding budget at 50% requires intervention by the application.

zgpl_digest packs version 2, load (16 bits), deviation, percent, calm count,
cooldown and thermal latch in descending byte order. Tiers and LOD bias
follow from percent. Zero
signals invalid state. This is a reproducibility check with no security role.
