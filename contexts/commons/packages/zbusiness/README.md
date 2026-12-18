# Living-city businesses

Simulate storefronts, workplaces, and services with a caller-owned shop array.
Each shop holds up to 16 catalog entries. Use stock for goods or bookable units
of a service. Business IDs are unique in the world, and item IDs are unique
within each shop. Initialization checks ID uniqueness. Keep the shop array
address, count, business IDs, and delivery delay fixed until reinitialization.

Start the clock in seconds from the first day of a repeating seven-day week.
Bit zero of the day mask enables the first day. Opening times are inclusive,
and closing times are exclusive. A shift that runs past midnight uses the
starting day's bit. Equal opening and closing times define a 24-hour shift.
Update staff attendance at shift changes and call-outs. Shops within scheduled
hours open when they reach their minimum staffing. Customer admissions use
the occupancy limit, and departures can occur after closing.

Purchases debit a buyer's cents and credit the shop's cash and gross revenue
at the price quoted for the stock and demand before the sale. Each purchase
returns a sale record. The price multiplier in basis points is
`clamp(7000 + floor(5000 × (max_stock − stock) / max_stock) + floor(3000 × recent_units / max_stock), 7000, 15000)`.
Full stock with no recent sales gives a 0.7x multiplier. Empty stock with
maximum recent demand gives 1.5x. The quote rounds
`base_price_cents × multiplier / 10000` down to whole cents, with a minimum
of one cent for a positive base price. Quotes that exceed the integer range
fail. Recent demand caps at the entry's maximum stock and decays by that
amount per hour.

Stock at or below the reorder point schedules one outstanding wholesale order
for the shortfall. Deliveries can arrive during closed hours. Each delivery pays
from the receiving shop's cash balance. An unfunded delivery clears its pending
order, preserves cash and stock, and can be ordered again on the next step.

Discovery filters by kind, current opening status, and available quantity. It
returns the nearest result in the horizontal plane, with the smallest business
ID winning ties. The example follows a morning cafe from staff check-in through
a sale and its wholesale delivery.
