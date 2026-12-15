# 🛡 Long-Tail Sentinel

**Live demo:** https://adeputra403.github.io/long-tail-sentinel/ — dashboard snapshot from a live CoinGecko megafilter scan on 15 Dec 2026, 12:28 UTC (19:28 WIB): the 6 newest Solana pools, all created that minute. The page shows its scan time; run the agent yourself with the quick start below (sample mode needs no key).

**Autonomous new-pool scout + watchlist monitor for Solana.** Built for the
[CoinGecko Long Tail hackathon](https://superteam.fun/earn/hackathon/long-tail)
(Superteam Earn, track **AI Agents**), 1–15 December 2026.

Every hour, dozens of new tokens launch on Solana. Most are noise; a few
carry obvious, checkable risks — a mint authority that is still live, a
honeypot flag, one developer holding a third of the supply. Long-Tail
Sentinel is an agent that runs on a schedule, screens every newly created
Solana pool, and gives each new token a **deterministic risk score (0–100)**
built from fixed rules over verifiable data — every point comes with a
human-readable reason and a source. It also watches a watchlist and raises
alerts when a token moves sharply or its liquidity thins out.

Scores are **risk flags, not a scam/safe verdict**. A high score means
"look closer"; a low score means "no red flags found in the data we could
see". Missing data never counts as safe — it is reported as low coverage.

![Dashboard](screenshots/1-dashboard.png)

![Wallet memo](screenshots/2-wallet.png)

## Quick start

```bash
# No dependencies — Python 3.12+ standard library only.
# Sample mode works with zero setup (bundled real data, fully deterministic):
python3 sentinel.py scan

# Live mode (needs a CoinGecko API key):
cp .env.example .env   # then put your key in .env
export $(cat .env | xargs)   # or: COINGECKO_API_KEY=CG-... python3 sentinel.py scan --mode live

# Read-only memo for any Solana wallet (no transactions, no SOL needed):
python3 sentinel.py wallet <WALLET_ADDRESS>
python3 sentinel.py wallet <WALLET_ADDRESS> --mode live
```

Output goes to `output/` by default: `dashboard.html` (static dashboard),
`report.json` (machine-readable), `wallet.html` / `wallet.json` (wallet
memos), `state.json` (previous run, for run-over-run alerts).

Schedule it (example — every 6 hours):

```cron
0 */6 * * * cd /path/to/long-tail-sentinel && COINGECKO_API_KEY=CG-... python3 sentinel.py scan --mode live
```

## How CoinGecko API is used

CoinGecko API is the core data source — every number on the dashboard traces
back to a CoinGecko onchain call (see `report.json` → `sources`):

| Call | What it feeds |
|---|---|
| `GET /onchain/pools/megafilter` (Analyst plan) | New Solana pools, newest first (`sort=pool_created_at_desc`) |
| `GET /onchain/networks/solana/new_pools` (Demo plan) | Same feed when no Analyst key is available |
| `GET /onchain/networks/solana/tokens/{mint}/info` | GT score, mint/freeze authority, honeypot flag, developer holding |
| `GET /onchain/networks/solana/tokens/{mint}/top_holders` (Analyst) | Top-10 holder concentration |
| `GET /onchain/simple/networks/solana/token_price/{mints}` | Watchlist + wallet holding prices |
| `GET /onchain/networks/solana/tokens/{mint}?include=top_pools` | Watchlist 24h change + liquidity from the token's top pool |

Data by [CoinGecko API](https://www.coingecko.com/en/api).

**Two modes.** `live` uses the key from `COINGECKO_API_KEY`
(`COINGECKO_API_PLAN=demo|pro`). `sample` (the default) uses
`sample_data/sample_bundle.json` — real data captured 2026-12-05T07:42:53Z
from CoinGecko onchain feeds (GeckoTerminal) and the public Solana RPC, so
anyone — including the judges — can run the agent end-to-end with no key
and get byte-identical output. Run it twice and compare the sha256 of
`report.json` / `dashboard.html`: they match.

## How Solana is used

All subjects are Solana onchain data — every pool and token screened is a
Solana DEX pool, and every wallet analysed is a Solana wallet:

1. **Onchain subject matter.** The entire universe is Solana pools/tokens
   (network `solana` on every onchain call). No other chain is touched.
2. **Wallet lookup, read-only.** `sentinel.py wallet <address>` reads a
   wallet's SPL token accounts through the public Solana RPC
   (`getTokenAccountsByOwner`) and prices each holding with CoinGecko —
   no transactions, no signatures, no SOL required.
3. **Onchain verification.** Total supply comes from the Solana RPC
   (`getTokenSupply`); holder-concentration data comes from CoinGecko
   top-holder data (Analyst) where available.

No transactions are ever sent, and the agent never holds a private key.

## How scoring works

Fixed rules, same input → same score, every time:

| Signal | Points |
|---|---|
| Mint authority still active | +25 |
| Freeze authority still active | +15 |
| Honeypot flag | +30 |
| GT score gap | (100 − GT) × 0.10 |
| Developer holding >10% / >5% / >1% | +12 / +7 / +3 |
| Top-10 holders >60% / >40% / >25% | +15 / +10 / +5 |
| Liquidity <1% of FDV / <5% | +10 / +5 |
| Pool age <1h / <6h / <24h | +10 / +5 / +2 |
| Buy/sell tax >10% / >5% | +10 / +5 |

When a fresh pool reports no FDV yet, liquidity is judged on reserve
depth instead: reserve under $1,000 scores +10, under $10,000 scores +5,
and a 24h volume under $100 on top of a deep reserve still scores +5
("barely traded"). One pool is kept per token mint: when the same token
has several pools, the deepest one (highest reserve) is scored and the
rest are dropped, so the dashboard never lists the same token twice.

Buy/sell tax deserves a note: CoinGecko onchain data does not report
buy/sell tax for Solana pools — verified against the live megafilter and
token-info responses on 2026-12-05, neither returns any tax field — so
the tax signal stays "unknown" and adds 0 points on Solana. The rule is
kept in the scorer for completeness.

Bands: **0–24 LOW · 25–49 MODERATE · 50–74 HIGH · 75–100 CRITICAL**
(capped at 100). Each score also carries a **data-coverage** percentage:
when a signal has no data, the dashboard says so instead of pretending
the token is safe.

Watchlist alerts fire when a token moves ≥25% in 24h, when its liquidity
is under 1% of FDV, when its liquidity falls ≥30% since the previous run,
or when its price moves ≥25% since the previous run. Thresholds live in
`config.json` — edit the watchlist there (token mint addresses) to follow
your own tokens.

## Files

```
sentinel.py                  the agent (Python 3.12+ stdlib only)
config.json                  watchlist + alert thresholds
sample_data/sample_bundle.json   bundled real sample data (captured 2026-12-05)
output/                      generated dashboard + report + wallet memo
screenshots/                  dashboard + wallet screenshots
.env.example                 key template (never commit a real key)
```

## Why this is an agent, not a dashboard

The agent runs on its own on a schedule, decides what to look at (the
newest pools), applies the same rules every time, and acts on what it finds
(alerts) — no human in the loop, no free-form LLM narration, every answer
grounded in data with a source attached. That is the track's lens:
*does it act reliably on its own, and are its answers grounded in data?*

## Changelog

- **2026-12-15 (demo refresh):** hosted demo regenerated from a live
  megafilter scan (`2026-12-15T12:28:37Z`) so judges see same-day data.
  No code changes: `sentinel.py`, scoring, and the bundled sample are
  untouched — sample mode still reproduces the 5 Dec dashboard
  byte-identically (verified by sha256 before publishing).
- **2026-12-05 (polish, after first live test):** one pool per token mint
  (deepest reserve wins); liquidity signal falls back to reserve depth +
  24h volume when FDV is not reported yet; fixed the megafilter field
  mapping — 24h volume, price change and transaction counts are nested
  under `volume_usd` / `price_change_percentage` / `transactions`, not
  flat `h24_*` keys; hardened `top_holders` against single-object and
  empty responses from fresh tokens. Sample-mode output is unchanged
  (byte-identical `report.json` / `dashboard.html`).

## Disclaimer

For research only — not investment advice. Risk scores are informational
flags computed from public data; they can be wrong in both directions.
Long-Tail Sentinel is not affiliated with CoinGecko.

## License

MIT — see [LICENSE](LICENSE).
