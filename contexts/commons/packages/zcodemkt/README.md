# zcodemkt

Chapter 16.4 implements logarithmic market scoring rule (LMSR) prediction
markets, deterministic evidence settlement, and a Brier and log-loss ledger.
The ISO C23 API uses caller-owned arrays and the status codes, ticks, and
digest primitives from zcontract 1.1.0. Link the standard math library where
the platform requires it.

## Quotes and credits

Pass 2–8 finite share quantities and positive finite liquidity to the LMSR
quote functions. Cost and trade quotes use whole shares and credits. An
absolute cost beyond the finite double range saturates at `DBL_MAX`.
Probability endpoints round inward when the exact probability would round to
zero or one. Incremental quotes avoid subtracting two rounded absolute
costs. The inverse returns the largest feasible representable positive share
quantity under the rounded quote, capped at `DBL_MAX`.

Book credits and shares use units of 2^-20. One winning share pays one credit,
including fractional shares. A trade rounds the signed LMSR charge toward
positive infinity to the next credit unit and records its post-trade quote.
A market sets aside the rounded-up LMSR worst-case loss from the reserve and
maintains collateral for every possible payout. The book caps total issued
credits and each outcome inventory at `ZCM_MAX_UNITS`. Each registration
adds its endowment to total issued credits. Exact conservation in units holds
across trader balances, open escrow, and the remaining house reserve.

Each trader can spend `balance - locked`. Profitable net proceeds from each
open position are locked until resolution or cancellation, when they may
need to be returned as part of a void. Free forecasts consume a forecast
slot. Every accepted trade or forecast contributes one observation to the
calibration ledger at resolution. Cumulative realized P&L is expressed in
credit units. Calibration sums are double precision.

## Evidence and risk

A resolution supplies a nonzero evidence digest and an observation tick at or
before the market deadline. The caller obtains the observation and digest and
controls when it stops accepting trades. Ratio resolution is available for
binary line survival and performance budget markets with outcome 1 at or
above the stored threshold. Call outcome resolution for externally
adjudicated evidence. Cancellation reverses each trader’s net charge,
returns the market subsidy to the reserve, and leaves calibration unchanged.

Risk selects open markets by exact subject or chapter ID. It weights the
failure probability (all outcomes other than outcome 1) by liquidity plus
cumulative absolute traded shares. Assign outcome 1 to success when creating
a market intended for risk reporting.

Keep live book storage and call arguments disjoint and provide exclusive
access when invoking the API. Book-array entries are readable inspection
data. The API owns their updates. Failed calls preserve their destinations
and the book.
