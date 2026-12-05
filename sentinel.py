#!/usr/bin/env python3
"""Long-Tail Sentinel — autonomous new-pool scout + watchlist monitor for Solana.

What it does (one scheduled run, no human in the loop):
  1. Finds newly created Solana liquidity pools (CoinGecko API onchain:
     megafilter on Analyst plans, new_pools on Demo plans; sample mode uses
     bundled real data captured from CoinGecko onchain feeds).
  2. Scores every new token with a DETERMINISTIC risk score (0-100) built
     from fixed rules over verifiable data: mint/freeze authority, honeypot
     flag, GT score, developer holding, holder concentration, liquidity vs
     FDV, pool age, buy/sell tax. Every point comes with a human-readable
     reason and a source — scores are flags, never a scam/ safe verdict.
  3. Watches a user watchlist (config.json) and raises alerts when a token
     moves sharply or its liquidity thins out.
  4. Writes a static dashboard (dashboard.html) + machine-readable report
     (report.json). A `wallet` subcommand analyses any Solana wallet
     read-only via the public Solana RPC (no transactions, no SOL needed).

Modes:
  sample (default)  bundled real data, frozen at capture time -> fully
                    deterministic output (byte-identical across runs).
  live              CoinGecko API with COINGECKO_API_KEY (Demo or Analyst).
                    COINGECKO_API_PLAN=demo|pro (default: demo).
                    Analyst enables the megafilter feed; Demo uses the
                    new_pools feed. Solana RPC calls need no key.

Python 3.12+ standard library only. No dependencies to install.
Data by CoinGecko API. Not affiliated with CoinGecko.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "0.1.0"
DEMO_BASE = "https://api.coingecko.com/api/v3"
PRO_BASE = "https://pro-api.coingecko.com/api/v3"
GT_BASE = "https://api.geckoterminal.com/api/v2"
RPC_URL = "https://api.mainnet-beta.solana.com"
TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
SOL_MINT = "So11111111111111111111111111111111111111112"


# ---------------------------------------------------------------- HTTP helpers
def http_get_json(url, headers=None, timeout=25, tries=3):
    """GET JSON with retries. Returns (data, status) or (None, status)."""
    last_status = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers=headers or {})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.load(resp), resp.status
        except urllib.error.HTTPError as e:
            last_status = e.code
            if e.code in (401, 403, 404):
                return None, e.code
            time.sleep(2 + i * 2)
        except Exception:
            time.sleep(2 + i * 2)
    return None, last_status


def http_post_json(url, payload, timeout=25, tries=3):
    """POST JSON (Solana RPC). Returns parsed result or None."""
    body = json.dumps(payload).encode("utf-8")
    for i in range(tries):
        try:
            req = urllib.request.Request(
                url, data=body, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                out = json.load(resp)
            if "error" in out:
                time.sleep(2 + i * 2)
                continue
            return out.get("result")
        except Exception:
            time.sleep(2 + i * 2)
    return None


def parse_ts(value):
    """Parse an ISO-8601 timestamp to epoch seconds; None if unparseable."""
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _num(value):
    """Coerce a JSON number-or-string to float; None if missing/invalid.

    CoinGecko/GeckoTerminal return some numerics as strings (e.g. "30.317",
    "0.22"), so every numeric read goes through here."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def fmt_usd(value):
    if value is None:
        return "n/a"
    try:
        v = float(value)
    except (TypeError, ValueError):
        return "n/a"
    if v == 0:
        return "$0"
    if v < 0.01:
        return "$%.2e" % v
    if v < 1000:
        return "$%.2f" % v
    if v < 1_000_000:
        return "$%s" % format(v, ",.0f")
    return "$%.2fM" % (v / 1_000_000)


def fmt_pct(value):
    if value is None:
        return "n/a"
    try:
        return "%+.1f%%" % float(value)
    except (TypeError, ValueError):
        return "n/a"


def _as_list(value):
    """Normalize a JSON:API `data` member to a list.

    CoinGecko usually returns a list, but some endpoints return a single
    resource object (dict) for a token, or null/[] when a fresh token has
    no data yet. Slicing or iterating the raw value would crash.
    """
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return []


def _data_attrs(data):
    """Attributes of a single-resource `data` member, or {} when absent."""
    item = (data or {}).get("data")
    if isinstance(item, dict):
        return item.get("attributes") or {}
    return {}


def _txns_total(value):
    """Total transactions from a transactions-window object.

    CoinGecko returns the 24h window as {"buys": n, "sells": n, ...};
    some feeds return a plain number already.
    """
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, dict):
        buys = _num(value.get("buys"))
        sells = _num(value.get("sells"))
        if buys is None and sells is None:
            return None
        return (buys or 0) + (sells or 0)
    return None


# ---------------------------------------------------------------- CoinGecko client
class CoinGecko:
    """CoinGecko API (Demo or Pro/Analyst) + keyless GeckoTerminal fallback.

    Onchain endpoints on api.coingecko.com require a key (Demo key is free).
    The megafilter feed is Analyst-only; Demo plans use the new_pools feed.
    """

    def __init__(self, api_key=None, plan="demo"):
        self.api_key = (api_key or "").strip() or None
        self.plan = (plan or "demo").lower()
        self.base = PRO_BASE if self.plan == "pro" else DEMO_BASE
        self.header = ("x-cg-pro-api-key" if self.plan == "pro"
                       else "x-cg-demo-api-key")

    def _get(self, path):
        headers = {}
        if self.api_key:
            headers[self.header] = self.api_key
        return http_get_json(self.base + path, headers=headers)

    def new_pools(self, limit=20):
        """Newest Solana pools. Megafilter (Analyst) -> new_pools (Demo)."""
        if self.plan == "pro" and self.api_key:
            data, status = self._get(
                "/onchain/pools/megafilter?page=1&networks=solana"
                "&sort=pool_created_at_desc&include=base_token,quote_token,dex")
            if data and _as_list(data.get("data")):
                return self._normalize_megafilter(data), "megafilter"
        data, status = self._get("/onchain/networks/solana/new_pools?page=1")
        if data and _as_list(data.get("data")):
            return self._normalize_pools(_as_list(data["data"])), "new_pools"
        return [], "none"

    def token_info(self, mint):
        """Security + trust data for one token (GT score, authorities, honeypot)."""
        data, _ = self._get(f"/onchain/networks/solana/tokens/{mint}/info")
        return _data_attrs(data) or None

    def token_prices(self, mints):
        """Current USD price per mint (up to 30 per call)."""
        out = {}
        for i in range(0, len(mints), 30):
            chunk = ",".join(mints[i:i + 30])
            data, _ = self._get(
                f"/onchain/simple/networks/solana/token_price/{chunk}")
            if data:
                attrs = _data_attrs(data)
                out.update(attrs.get("token_prices") or {})
        return out

    def token_top_pool(self, mint):
        """Top pool of a token (for 24h change + liquidity). Returns dict or None."""
        data, _ = self._get(
            f"/onchain/networks/solana/tokens/{mint}?include=top_pools")
        if not data:
            return None
        included = _as_list(data.get("included"))
        for item in included:
            if isinstance(item, dict) and item.get("type") == "pool":
                a = item.get("attributes") or {}
                return {
                    "pool_address": a.get("address"),
                    "reserve_in_usd": a.get("reserve_in_usd"),
                    "fdv_usd": a.get("fdv_usd"),
                    "price_change_h24": (a.get("price_change_percentage") or {}).get("h24"),
                    "volume_usd_h24": (a.get("volume_usd") or {}).get("h24"),
                }
        return None

    def top_holders(self, mint, limit=10):
        """Top holders (Analyst). Returns list of {address, percentage} or None."""
        data, _ = self._get(
            f"/onchain/networks/solana/tokens/{mint}/top_holders")
        holders = []
        for h in _as_list((data or {}).get("data"))[:limit]:
            if not isinstance(h, dict):
                continue
            a = h.get("attributes") or {}
            holders.append({
                "address": a.get("address"),
                "percentage": a.get("percentage"),
                "amount": a.get("amount"),
            })
        return holders or None

    @staticmethod
    def _normalize_pools(items):
        pools = []
        for p in items:
            a = p.get("attributes") or {}
            rel = p.get("relationships") or {}
            base = ((rel.get("base_token") or {}).get("data") or {}).get("id", "")
            pools.append({
                "pool_address": a.get("address"),
                "pool_name": a.get("name"),
                "pool_created_at": a.get("pool_created_at"),
                "dex": ((rel.get("dex") or {}).get("data") or {}).get("id"),
                "base_token_mint": base.replace("solana_", ""),
                "base_token_price_usd": a.get("base_token_price_usd"),
                "fdv_usd": a.get("fdv_usd"),
                "reserve_in_usd": a.get("reserve_in_usd"),
                "volume_usd_h24": (a.get("volume_usd") or {}).get("h24"),
                "price_change_h24": (a.get("price_change_percentage") or {}).get("h24"),
                "txns_h24": _txns_total((a.get("transactions") or {}).get("h24")),
            })
        return pools

    @staticmethod
    def _normalize_megafilter(data):
        pools = []
        included = {}
        for i in _as_list(data.get("included")):
            if isinstance(i, dict) and i.get("id"):
                included[i["id"]] = i
        for p in _as_list(data.get("data")):
            if not isinstance(p, dict):
                continue
            a = p.get("attributes") or {}
            rel = p.get("relationships") or {}
            base_id = ((rel.get("base_token") or {}).get("data") or {}).get("id", "")
            base = included.get(base_id, {})
            pools.append({
                "pool_address": a.get("address"),
                "pool_name": a.get("name"),
                "pool_created_at": a.get("pool_created_at"),
                "dex": ((rel.get("dex") or {}).get("data") or {}).get("id"),
                "base_token_mint": base_id.replace("solana_", ""),
                "base_token_price_usd": a.get("base_token_price_usd"),
                "fdv_usd": a.get("fdv_usd"),
                "reserve_in_usd": a.get("reserve_in_usd"),
                # Megafilter nests 24h figures under volume_usd /
                # price_change_percentage / transactions (flat h24_* keys
                # do not exist in this feed — verified 2026-12-05).
                "volume_usd_h24": ((a.get("volume_usd") or {}).get("h24")
                                   or a.get("h24_volume_usd")),
                "price_change_h24": ((a.get("price_change_percentage") or {}).get("h24")
                                      or a.get("h24_price_change_percentage")),
                "txns_h24": _txns_total((a.get("transactions") or {}).get("h24")),
                "buy_tax_pct": a.get("buy_tax_percentage"),
                "sell_tax_pct": a.get("sell_tax_percentage"),
                "base_token_name": (base.get("attributes") or {}).get("name"),
                "base_token_symbol": (base.get("attributes") or {}).get("symbol"),
            })
        return pools


# ---------------------------------------------------------------- Solana RPC (no key)
def rpc_token_supply(mint):
    res = http_post_json(RPC_URL, {"jsonrpc": "2.0", "id": 1,
                                   "method": "getTokenSupply",
                                   "params": [mint]})
    if res:
        return (res.get("value") or {}).get("uiAmountString")
    return None


def rpc_token_accounts(owner):
    """All SPL token accounts of a wallet (read-only). Returns holdings list."""
    res = http_post_json(RPC_URL, {"jsonrpc": "2.0", "id": 1,
                                   "method": "getTokenAccountsByOwner",
                                   "params": [owner, {"programId": TOKEN_PROGRAM},
                                              {"encoding": "jsonParsed"}]})
    holdings = []
    if not res:
        return holdings
    for acc in res.get("value", []):
        info = (acc.get("account") or {}).get("data", {}).get("parsed", {}).get("info") or {}
        amt = info.get("tokenAmount") or {}
        holdings.append({
            "mint": info.get("mint"),
            "amount": amt.get("uiAmountString"),
            "decimals": amt.get("decimals"),
        })
    return holdings


# ---------------------------------------------------------------- Sample data
def load_sample(bundle_path):
    with open(bundle_path, "r", encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------- Risk scoring
# Deterministic rules over verifiable data. Every point carries a reason.
# Score 0-100 (higher = riskier). Bands: 0-24 LOW, 25-49 MODERATE,
# 50-74 HIGH, 75-100 CRITICAL. Scores are risk FLAGS, not a scam verdict.
def _authority_flag(value, active_points, name):
    """Mint/freeze authority: an address means still active; 'no' = revoked."""
    if value is None:
        return 0, f"{name} unknown — could not verify from data", False
    if isinstance(value, str) and value.strip().lower() == "no":
        return 0, f"{name} revoked — supply cannot be changed this way", True
    if isinstance(value, str) and value.strip():
        return active_points, (f"{name} still active ({value[:8]}...) — "
                                "supply can be changed by its holder"), True
    return 0, f"{name} unknown — could not verify from data", False


def score_token(pool, info, top10_pct=None):
    """Score one new token. `pool`: pool record; `info`: token-info record
    (may be None); `top10_pct`: top-10 holder share in percent or None.
    Returns dict with score, band, flags, coverage, confidence."""
    info = info or {}
    flags = []
    seen = 0
    total = 9

    pts, reason, ok = _authority_flag(info.get("mint_authority"), 25, "Mint authority")
    flags.append({"code": "mint_authority", "points": pts, "reason": reason})
    seen += ok

    pts, reason, ok = _authority_flag(info.get("freeze_authority"), 15, "Freeze authority")
    flags.append({"code": "freeze_authority", "points": pts, "reason": reason})
    seen += ok

    honeypot = info.get("is_honeypot")
    if honeypot == "yes":
        flags.append({"code": "honeypot", "points": 30,
                      "reason": "Flagged as honeypot — sells may fail"})
        seen += 1
    elif honeypot == "no":
        flags.append({"code": "honeypot", "points": 0,
                      "reason": "Not flagged as honeypot"})
        seen += 1
    else:
        flags.append({"code": "honeypot", "points": 0,
                      "reason": "Honeypot status unknown — no check result"})

    gt = _num(info.get("gt_score"))
    if gt is not None:
        pts = round((100 - gt) * 0.10)
        flags.append({"code": "gt_score", "points": pts,
                      "reason": "GT score %.1f/100 (CoinGecko trust score)" % gt})
        seen += 1
    else:
        flags.append({"code": "gt_score", "points": 0,
                      "reason": "GT score unavailable"})

    dev = _num(info.get("developer_holding_percentage"))
    if dev is not None:
        if dev > 10:
            pts, why = 12, "Developer holds %.2f%% of supply" % dev
        elif dev > 5:
            pts, why = 7, "Developer holds %.2f%% of supply" % dev
        elif dev > 1:
            pts, why = 3, "Developer holds %.2f%% of supply" % dev
        else:
            pts, why = 0, "Developer holds %.2f%% of supply" % dev
        flags.append({"code": "developer_holding", "points": pts, "reason": why})
        seen += 1
    else:
        flags.append({"code": "developer_holding", "points": 0,
                      "reason": "Developer holding unknown"})

    if top10_pct is not None:
        top10_pct = _num(top10_pct)
    if top10_pct is not None:
        if top10_pct > 60:
            pts, why = 15, "Top-10 holders own %.1f%% of supply" % top10_pct
        elif top10_pct > 40:
            pts, why = 10, "Top-10 holders own %.1f%% of supply" % top10_pct
        elif top10_pct > 25:
            pts, why = 5, "Top-10 holders own %.1f%% of supply" % top10_pct
        else:
            pts, why = 0, "Top-10 holders own %.1f%% of supply" % top10_pct
        flags.append({"code": "holder_concentration", "points": pts, "reason": why})
        seen += 1
    else:
        flags.append({"code": "holder_concentration", "points": 0,
                      "reason": "Top-holder data unavailable — concentration unverified"})

    reserve = _num(pool.get("reserve_in_usd"))
    fdv = _num(pool.get("fdv_usd"))
    volume = _num(pool.get("volume_usd_h24"))
    if reserve is not None and fdv not in (None, 0):
        ratio = reserve / fdv * 100
        if ratio < 1:
            pts, why = 10, "Liquidity is %.2f%% of FDV — very thin market" % ratio
        elif ratio < 5:
            pts, why = 5, "Liquidity is %.2f%% of FDV — thin market" % ratio
        else:
            pts, why = 0, "Liquidity is %.1f%% of FDV" % ratio
        flags.append({"code": "liquidity_vs_fdv", "points": pts, "reason": why})
        seen += 1
    elif reserve is not None:
        # FDV is not reported yet for very fresh pools: judge liquidity on
        # reserve depth, plus 24h trading volume when available.
        if reserve < 1000:
            pts, why = 10, ("Liquidity only %s (FDV unavailable — "
                            "judged on reserve alone)" % fmt_usd(reserve))
        elif reserve < 10000:
            pts, why = 5, ("Liquidity %s (FDV unavailable — "
                           "judged on reserve alone)" % fmt_usd(reserve))
        else:
            pts, why = 0, ("Liquidity %s (FDV unavailable — "
                           "judged on reserve alone)" % fmt_usd(reserve))
        if volume is not None and volume < 100:
            # Deep reserve but (almost) no trading in 24h: illiquid in
            # practice, whatever the reserve says.
            pts = max(pts, 5)
            why += "; 24h volume only %s — barely traded" % fmt_usd(volume)
        elif volume is not None:
            why += "; 24h volume %s" % fmt_usd(volume)
        flags.append({"code": "liquidity_vs_fdv", "points": pts, "reason": why})
        seen += 1
    else:
        flags.append({"code": "liquidity_vs_fdv", "points": 0,
                      "reason": "Liquidity or FDV unavailable"})

    created = parse_ts(pool.get("pool_created_at"))
    as_of = parse_ts(pool.get("_as_of"))
    if created and as_of:
        age_h = max(0.0, (as_of - created) / 3600.0)
        if age_h < 1:
            pts, why = 10, "Pool created %.0f min ago — brand new, unproven" % max(1.0, age_h * 60)
        elif age_h < 6:
            pts, why = 5, "Pool created %.1f h ago" % age_h
        elif age_h < 24:
            pts, why = 2, "Pool created %.1f h ago" % age_h
        else:
            pts, why = 0, "Pool is %.1f days old" % (age_h / 24.0)
        flags.append({"code": "pool_age", "points": pts, "reason": why})
        seen += 1
    else:
        flags.append({"code": "pool_age", "points": 0,
                      "reason": "Pool age unknown"})

    tax = None
    for key in ("buy_tax_pct", "sell_tax_pct"):
        v = _num(pool.get(key))
        if v is not None:
            tax = v if tax is None else max(tax, v)
    if tax is not None:
        if tax > 10:
            pts, why = 10, "Buy/sell tax %.1f%% — very high" % tax
        elif tax > 5:
            pts, why = 5, "Buy/sell tax %.1f%% — high" % tax
        else:
            pts, why = 0, "Buy/sell tax %.1f%%" % tax
        flags.append({"code": "tax", "points": pts, "reason": why})
        seen += 1
    else:
        flags.append({"code": "tax", "points": 0,
                      "reason": "Buy/sell tax unknown (needs Analyst megafilter)"})

    score = min(100, sum(f["points"] for f in flags))
    band = ("LOW" if score <= 24 else "MODERATE" if score <= 49
            else "HIGH" if score <= 74 else "CRITICAL")
    coverage = seen / total
    confidence = ("HIGH" if coverage >= 0.75 else
                  "MEDIUM" if coverage >= 0.5 else "LOW")
    return {
        "score": score,
        "band": band,
        "flags": [f for f in flags if f["points"] > 0 or f["code"] in
                  ("mint_authority", "freeze_authority", "honeypot")],
        "all_flags": flags,
        "coverage": round(coverage, 2),
        "confidence": confidence,
    }


# ---------------------------------------------------------------- Watchlist
def check_watchlist(entries, threshold_pct=25.0, prev_state=None):
    """Alerts from one snapshot (+ optional previous-run comparison).
    `entries`: [{mint, symbol, name, price_usd, price_change_h24,
    reserve_in_usd, fdv_usd}]. Returns list of alert dicts."""
    alerts = []
    prev = (prev_state or {}).get("watchlist", {})
    for e in entries:
        mint = e.get("mint")
        symbol = e.get("symbol") or (mint or "")[:8]
        h24 = _num(e.get("price_change_h24"))
        if h24 is not None and abs(h24) >= threshold_pct:
            alerts.append({
                "mint": mint, "symbol": symbol, "kind": "price_move",
                "severity": "HIGH" if abs(h24) >= 50 else "MEDIUM",
                "message": "%s moved %s in 24h (threshold ±%.0f%%)"
                           % (symbol, fmt_pct(h24), threshold_pct),
            })
        reserve = _num(e.get("reserve_in_usd"))
        fdv = _num(e.get("fdv_usd"))
        if reserve is not None and fdv not in (None, 0):
            if reserve / fdv * 100 < 1:
                alerts.append({
                    "mint": mint, "symbol": symbol, "kind": "thin_liquidity",
                    "severity": "MEDIUM",
                    "message": "%s liquidity is under 1%% of FDV (%s vs %s)"
                               % (symbol, fmt_usd(reserve), fmt_usd(fdv)),
                })
        if mint in prev and _num(e.get("price_usd")) is not None:
            old = _num(prev[mint].get("price_usd"))
            if old:
                move = (_num(e["price_usd"]) - old) / old * 100
                if abs(move) >= threshold_pct:
                    alerts.append({
                        "mint": mint, "symbol": symbol, "kind": "price_move_since_last_run",
                        "severity": "HIGH" if abs(move) >= 50 else "MEDIUM",
                        "message": "%s moved %s since the last run" % (symbol, fmt_pct(move)),
                    })
            old_res = _num(prev[mint].get("reserve_in_usd"))
            if old_res and reserve is not None:
                drop = (old_res - reserve) / old_res * 100
                if drop >= 30:
                    alerts.append({
                        "mint": mint, "symbol": symbol, "kind": "liquidity_drop",
                        "severity": "HIGH",
                        "message": "%s liquidity fell %.1f%% since the last run" % (symbol, drop),
                    })
    return alerts


# ---------------------------------------------------------------- Wallet memo (read-only)
def wallet_memo(address, prices):
    """Build a wallet memo from RPC holdings + USD prices (no transactions)."""
    holdings = rpc_token_accounts(address)
    rows = []
    total = 0.0
    for h in holdings:
        price = prices.get(h["mint"]) if prices else None
        try:
            amount = float(h["amount"] or 0)
        except (TypeError, ValueError):
            amount = 0.0
        value = amount * float(price) if price is not None else None
        if value is not None:
            total += value
        rows.append({
            "mint": h["mint"],
            "amount": h["amount"],
            "decimals": h["decimals"],
            "price_usd": price,
            "value_usd": value,
        })
    rows.sort(key=lambda r: (r["value_usd"] is None, -(r["value_usd"] or 0)))
    top_share = None
    if total > 0 and rows and rows[0]["value_usd"] is not None:
        top_share = rows[0]["value_usd"] / total * 100
    return {
        "address": address,
        "holdings": rows,
        "total_value_usd": round(total, 2),
        "holding_count": len(rows),
        "top_holding_share_pct": round(top_share, 1) if top_share is not None else None,
    }


# ---------------------------------------------------------------- Rendering
CSS = """
body{font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
margin:0;background:#0d1117;color:#e6edf3}
.wrap{max-width:1080px;margin:0 auto;padding:24px 20px 40px}
h1{font-size:28px;margin:0 0 4px}
.sub{color:#8b949e;margin:0 0 18px}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;
font-weight:700;letter-spacing:.04em}
.badge.sample{background:#1f6feb;color:#fff}
.badge.live{background:#238636;color:#fff}
.band{font-weight:700;padding:2px 8px;border-radius:6px;font-size:12px}
.band.LOW{background:#238636;color:#fff}
.band.MODERATE{background:#9e6a03;color:#fff}
.band.HIGH{background:#da3633;color:#fff}
.band.CRITICAL{background:#8b0000;color:#fff}
.score{font-size:20px;font-weight:800}
table{width:100%;border-collapse:collapse;margin:14px 0;font-size:14px}
th{text-align:left;color:#8b949e;border-bottom:1px solid #30363d;padding:8px 6px}
td{border-bottom:1px solid #21262d;padding:8px 6px;vertical-align:top}
tr:hover td{background:#161b22}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px 18px;margin:16px 0}
.kpi{display:flex;gap:16px;flex-wrap:wrap}
.kpi div{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:12px 16px;min-width:120px}
.kpi b{font-size:22px;display:block}
.kpi span{color:#8b949e;font-size:12px}
.alert{border-left:4px solid #da3633;background:#2a1215;padding:10px 14px;margin:8px 0;border-radius:0 8px 8px 0}
.alert.MEDIUM{border-left-color:#d29922;background:#2a2206}
.flag{color:#f0883e;font-size:13px}
.muted{color:#8b949e;font-size:13px}
details{font-size:13px;color:#c9d1d9}
summary{cursor:pointer;color:#58a6ff}
footer{color:#8b949e;font-size:12px;margin-top:28px;border-top:1px solid #30363d;padding-top:12px}
a{color:#58a6ff}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}
"""

BAND_LABEL = {"LOW": "Low risk", "MODERATE": "Moderate risk",
              "HIGH": "High risk", "CRITICAL": "Critical risk"}


def _esc(text):
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def render_dashboard(report):
    mode = report["mode"]
    badge = ('<span class="badge sample">SAMPLE MODE</span>' if mode == "sample"
             else '<span class="badge live">LIVE MODE</span>')
    bands = {"LOW": 0, "MODERATE": 0, "HIGH": 0, "CRITICAL": 0}
    for p in report["pools"]:
        bands[p["risk"]["band"]] += 1
    rows = []
    for i, p in enumerate(report["pools"], 1):
        r = p["risk"]
        tok = p["token"]
        flag_html = "<br>".join(
            '<span class="flag">+%d — %s</span>' % (f["points"], _esc(f["reason"]))
            for f in r["flags"] if f["points"] > 0)
        notes = "<br>".join(
            '<span class="muted">%s</span>' % _esc(f["reason"])
            for f in r["all_flags"] if f["points"] == 0 and f["code"] in
            ("mint_authority", "freeze_authority", "honeypot",
             "holder_concentration", "liquidity_vs_fdv", "tax"))
        details = ('<details><summary>why this score</summary>%s%s</details>'
                   % (flag_html, ("<br>" + notes) if notes else ""))
        rows.append(
            "<tr><td>%d</td><td><b>%s</b><br><span class='muted'>%s</span><br>"
            "<span class='mono'>%s</span></td><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td><td>%s</td>"
            "<td><span class='score'>%d</span><br><span class='band %s'>%s</span><br>"
            "<span class='muted'>coverage %d%% · %s confidence</span><br>%s</td></tr>"
            % (i, _esc(tok.get("symbol") or "?"), _esc(tok.get("name") or ""),
               _esc((p["pool"].get("base_token_mint") or "")[:12]),
               _esc(p["pool"].get("pool_age_label") or "n/a"),
               fmt_usd(p["pool"].get("base_token_price_usd")),
               fmt_usd(p["pool"].get("fdv_usd")),
               fmt_usd(p["pool"].get("reserve_in_usd")),
               ("%.1f" % _num(tok["gt_score"]) if _num(tok.get("gt_score")) is not None else "n/a"),
               r["score"], r["band"], BAND_LABEL[r["band"]],
               int(r["coverage"] * 100), r["confidence"].lower(), details))
    alert_html = ""
    if report["alerts"]:
        alert_html = "".join(
            '<div class="alert %s"><b>%s</b> — %s</div>'
            % (_esc(a["severity"]), _esc(a["symbol"]), _esc(a["message"]))
            for a in report["alerts"])
    else:
        alert_html = '<p class="muted">No alerts — nothing on the watchlist moved beyond its thresholds.</p>'
    watch_rows = "".join(
        "<tr><td><b>%s</b><br><span class='muted'>%s</span></td><td>%s</td>"
        "<td>%s</td></tr>"
        % (_esc(w.get("symbol") or "?"), _esc(w.get("name") or ""),
           fmt_usd(w.get("price_usd")), fmt_pct(w.get("price_change_h24")))
        for w in report["watchlist"])
    wallet_html = ""
    if report.get("wallet"):
        w = report["wallet"]
        wrows = "".join(
            "<tr><td><b>%s</b><br><span class='mono'>%s</span></td><td>%s</td>"
            "<td>%s</td><td>%s</td></tr>"
            % (_esc(h.get("symbol") or h["mint"][:8]), _esc(h["mint"][:16]),
               _esc(h.get("amount") or "0"), fmt_usd(h.get("price_usd")),
               fmt_usd(h.get("value_usd")))
            for h in w["holdings"])
        wallet_html = (
            "<h2>Wallet memo (read-only)</h2><div class='card'>"
            "<p>Wallet <span class='mono'>%s</span> — %d holdings, total value <b>%s</b>"
            "%s</p><table><tr><th>Token</th><th>Amount</th><th>Price</th>"
            "<th>Value</th></tr>%s</table></div>"
            % (_esc(w["address"]), w["holding_count"], fmt_usd(w["total_value_usd"]),
               (" — top holding is %.1f%% of the wallet" % w["top_holding_share_pct"])
               if w.get("top_holding_share_pct") is not None else "",
               wrows))
    return """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Long-Tail Sentinel — Solana new-pool risk scan</title>
<style>%s</style></head><body><div class="wrap">
<h1>🛡 Long-Tail Sentinel</h1>
<p class="sub">Autonomous scout for newly created Solana pools + watchlist monitor.
%s &nbsp;·&nbsp; Data as of %s &nbsp;·&nbsp; %d pools scanned</p>
<div class="kpi">
<div><b>%d</b><span>pools scanned</span></div>
<div><b>%d</b><span>LOW risk</span></div>
<div><b>%d</b><span>MODERATE</span></div>
<div><b>%d</b><span>HIGH</span></div>
<div><b>%d</b><span>CRITICAL</span></div>
<div><b>%d</b><span>watchlist alerts</span></div>
</div>
<h2>New pools — ranked by risk score</h2>
<table><tr><th>#</th><th>Token</th><th>Pool age</th><th>Price</th><th>FDV</th>
<th>Liquidity</th><th>GT score</th><th>Risk score</th></tr>%s</table>
<p class="muted">Scores are transparent risk flags built from fixed rules over
verifiable data — not a scam/safe verdict. A high score means "look closer",
a low score means "no red flags found in the data we could see". Tokens with
low data coverage are marked as such; missing data never counts as safe.</p>
<h2>Watchlist alerts</h2>%s
<h2>Watchlist</h2>
<table><tr><th>Token</th><th>Price</th><th>24h change</th></tr>%s</table>
%s
<footer>
<p><b>How scoring works:</b> mint authority active +25 · freeze authority
active +15 · honeypot flag +30 · GT score gap ×0.10 · developer holding
&gt;10%% +12 / &gt;5%% +7 / &gt;1%% +3 · top-10 holders &gt;60%% +15 / &gt;40%%
+10 / &gt;25%% +5 · liquidity &lt;1%% of FDV +10 / &lt;5%% +5 · pool age
&lt;1h +10 / &lt;6h +5 / &lt;24h +2 · buy/sell tax &gt;10%% +10 / &gt;5%% +5.
Bands: 0–24 LOW · 25–49 MODERATE · 50–74 HIGH · 75–100 CRITICAL.</p>
<p>Data by <a href="https://www.coingecko.com/en/api">CoinGecko API</a>
(onchain data via GeckoTerminal) and the public Solana RPC.
Every number links back to its source in report.json.
This tool is for research only and is not investment advice.
Long-Tail Sentinel is not affiliated with CoinGecko.</p>
</footer></div></body></html>""" % (
        CSS, badge, _esc(report["as_of"]), len(report["pools"]),
        len(report["pools"]), bands["LOW"], bands["MODERATE"], bands["HIGH"],
        bands["CRITICAL"], len(report["alerts"]),
        "".join(rows), alert_html, watch_rows, wallet_html)


def render_wallet_page(memo, as_of, mode):
    rows = "".join(
        "<tr><td><b>%s</b><br><span class='mono'>%s</span></td><td>%s</td>"
        "<td>%s</td><td>%s</td></tr>"
        % (_esc(h.get("symbol") or h["mint"][:8]), _esc(h["mint"][:16]),
           _esc(h.get("amount") or "0"), fmt_usd(h.get("price_usd")),
           fmt_usd(h.get("value_usd")))
        for h in memo["holdings"])
    return """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Wallet memo — Long-Tail Sentinel</title><style>%s</style></head>
<body><div class="wrap"><h1>🛡 Long-Tail Sentinel — wallet memo</h1>
<p class="sub">Read-only analysis. No transactions were made. Data as of %s.</p>
<div class="card"><p>Wallet <span class="mono">%s</span><br>
%d holdings · total value <b>%s</b>%s</p>
<table><tr><th>Token</th><th>Amount</th><th>Price</th><th>Value</th></tr>%s</table>
</div><footer><p>Data by <a href="https://www.coingecko.com/en/api">CoinGecko API</a>
and the public Solana RPC. Not investment advice.</p></footer>
</div></body></html>""" % (
        CSS, _esc(as_of), _esc(memo["address"]), memo["holding_count"],
        fmt_usd(memo["total_value_usd"]),
        (" — top holding is %.1f%% of the wallet" % memo["top_holding_share_pct"])
        if memo.get("top_holding_share_pct") is not None else "",
        rows)


# ---------------------------------------------------------------- Runs
def _age_label(pool, as_of):
    created = parse_ts(pool.get("pool_created_at"))
    ref = parse_ts(as_of)
    if not created or not ref:
        return "n/a"
    mins = max(0.0, (ref - created) / 60.0)
    if mins < 60:
        return "%.0f min" % max(1.0, mins)
    if mins < 1440:
        return "%.1f h" % (mins / 60.0)
    return "%.1f d" % (mins / 1440.0)


def load_config(path):
    default = {
        "watchlist": [
            {"mint": SOL_MINT, "label": "SOL", "alert_h24_pct": 25},
            {"mint": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
             "label": "USDC", "alert_h24_pct": 25},
        ],
        "scan": {"max_pools": 6},
        "alerts": {"h24_pct": 25.0, "liquidity_drop_pct": 30.0},
    }
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            user = json.load(f)
        for key in default:
            if isinstance(user.get(key), dict):
                merged = dict(default[key])
                merged.update(user[key])
                default[key] = merged
            elif key in user:
                default[key] = user[key]
    return default


def _pool_view(pool, info, score, as_of):
    pool = dict(pool)
    pool["_as_of"] = as_of
    pool["pool_age_label"] = _age_label(pool, as_of)
    token = {
        "name": (info or {}).get("name") or pool.get("base_token_name"),
        "symbol": (info or {}).get("symbol") or pool.get("base_token_symbol"),
        "gt_score": (info or {}).get("gt_score"),
    }
    return {"pool": pool, "token": token, "risk": score}


def dedup_pools(pools):
    """One pool per base token mint.

    The same token often has several pools (multiple DEXes / quote
    tokens); scoring each one separately floods the dashboard with
    duplicates. Keep the deepest pool (highest reserve), tie-break by
    newest pool, then by pool address for determinism. Pools without a
    mint are kept as-is, keyed by pool address. Feed order is kept.
    """
    best = {}
    order = []
    for p in pools:
        if not isinstance(p, dict):
            continue
        mint = p.get("base_token_mint") or ""
        key = mint if mint else "addr:" + str(p.get("pool_address") or "")
        cur = best.get(key)
        if cur is None:
            best[key] = p
            order.append(key)
            continue
        res_new = _num(p.get("reserve_in_usd")) or 0
        res_cur = _num(cur.get("reserve_in_usd")) or 0
        if res_new > res_cur:
            best[key] = p
        elif res_new == res_cur:
            ts_new = parse_ts(p.get("pool_created_at")) or 0
            ts_cur = parse_ts(cur.get("pool_created_at")) or 0
            if (ts_new > ts_cur
                    or (ts_new == ts_cur
                        and str(p.get("pool_address") or "")
                        > str(cur.get("pool_address") or ""))):
                best[key] = p
    return [best[k] for k in order]


def run_scan(mode, out_dir, config, bundle_path, max_pools):
    os.makedirs(out_dir, exist_ok=True)
    alerts_cfg = config.get("alerts", {})
    threshold = float(alerts_cfg.get("h24_pct", 25.0))
    state_path = os.path.join(out_dir, "state.json")
    prev_state = {}
    if os.path.exists(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                prev_state = json.load(f)
        except (ValueError, OSError):
            prev_state = {}

    if mode == "sample":
        bundle = load_sample(bundle_path)
        as_of = bundle["as_of"]
        feed = "sample_bundle"
        pool_views = []
        for pool in bundle["pools"][:max_pools]:
            pool = dict(pool)
            pool["_as_of"] = as_of
            score = score_token(pool, pool.get("token"))
            pool_views.append(_pool_view(pool, pool.get("token"), score, as_of))
        watchlist = []
        for w in bundle["watchlist"]:
            watchlist.append({
                "mint": w["mint"], "name": w.get("name"), "symbol": w.get("symbol"),
                "price_usd": w.get("price_usd"),
                "price_change_h24": w.get("price_change_h24"),
                "volume_usd_h24": w.get("volume_usd_h24"),
                "fdv_usd": w.get("fdv_usd"),
                "reserve_in_usd": w.get("reserve_in_usd"),
            })
        # sample watchlist h24: fall back to the pool record when present
        pool_by_mint = {p["base_token_mint"]: p for p in bundle["pools"]}
        for w in watchlist:
            if w["price_change_h24"] is None and w["mint"] in pool_by_mint:
                w["price_change_h24"] = pool_by_mint[w["mint"]].get("price_change_h24")
        wallet = bundle.get("wallet")
        wallet_memo_out = None
        if wallet:
            rows = []
            total = 0.0
            for h in wallet["holdings"]:
                try:
                    amount = float(h.get("amount") or 0)
                except (TypeError, ValueError):
                    amount = 0.0
                price = h.get("price_usd")
                value = amount * float(price) if price is not None else None
                if value is not None:
                    total += value
                rows.append({"mint": h["mint"], "symbol": h.get("symbol"),
                             "name": h.get("name"), "amount": h.get("amount"),
                             "decimals": h.get("decimals"),
                             "price_usd": price, "value_usd": value})
            rows.sort(key=lambda r: (r["value_usd"] is None, -(r["value_usd"] or 0)))
            top = (rows[0]["value_usd"] / total * 100
                   if total > 0 and rows and rows[0]["value_usd"] is not None else None)
            wallet_memo_out = {
                "address": wallet["address"], "holdings": rows,
                "total_value_usd": round(total, 2),
                "holding_count": len(rows),
                "top_holding_share_pct": round(top, 1) if top is not None else None,
            }
    else:
        cg = CoinGecko(api_key=os.environ.get("COINGECKO_API_KEY"),
                       plan=os.environ.get("COINGECKO_API_PLAN", "demo"))
        pools, feed = cg.new_pools(limit=max_pools)
        pools = dedup_pools(pools)
        as_of = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        pool_views = []
        for pool in pools[:max_pools]:
            pool = dict(pool)
            pool["_as_of"] = as_of
            info = cg.token_info(pool["base_token_mint"]) if pool.get("base_token_mint") else None
            top10 = None
            if cg.plan == "pro":
                holders = cg.top_holders(pool["base_token_mint"]) or []
                top10 = sum(float(h.get("percentage") or 0) for h in holders)
            score = score_token(pool, info, top10_pct=top10 or None)
            pool_views.append(_pool_view(pool, info, score, as_of))
            time.sleep(0.4)
        mints = [w["mint"] for w in config.get("watchlist", [])]
        prices = cg.token_prices(mints) if mints else {}
        if not prices and mints:  # keyless fallback for prices
            prices = {}
            data, _ = http_get_json(
                GT_BASE + "/simple/networks/solana/token_price/" + ",".join(mints))
            if data:
                prices = (_data_attrs(data)).get("token_prices", {})
        watchlist = []
        for w in config.get("watchlist", []):
            top = cg.token_top_pool(w["mint"]) or {}
            watchlist.append({
                "mint": w["mint"], "name": w.get("label"),
                "symbol": w.get("label"), "price_usd": prices.get(w["mint"]),
                "price_change_h24": top.get("price_change_h24"),
                "volume_usd_h24": top.get("volume_usd_h24"),
                "fdv_usd": top.get("fdv_usd"),
                "reserve_in_usd": top.get("reserve_in_usd"),
            })
            time.sleep(0.4)
        wallet_memo_out = None

    pool_views.sort(key=lambda v: (-v["risk"]["score"], v["pool"].get("pool_created_at", ""),
                                   v["pool"].get("base_token_mint", "")))
    alerts = check_watchlist(watchlist, threshold_pct=threshold, prev_state=prev_state)
    report = {
        "agent": "long-tail-sentinel",
        "version": VERSION,
        "mode": mode,
        "feed": feed,
        "as_of": as_of,
        "pools": pool_views,
        "watchlist": watchlist,
        "alerts": alerts,
        "wallet": wallet_memo_out,
        "sources": {
            "pools": ("CoinGecko API onchain (%s)" % feed) if mode == "live"
                     else "Bundled sample captured from GeckoTerminal "
                          "(CoinGecko onchain) + Solana public RPC",
            "prices": "CoinGecko API token_price" if mode == "live"
                      else "Bundled sample (GeckoTerminal simple prices)",
            "wallet": "Solana public RPC getTokenAccountsByOwner",
        },
    }
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, sort_keys=True)
    with open(os.path.join(out_dir, "dashboard.html"), "w", encoding="utf-8") as f:
        f.write(render_dashboard(report))
    new_state = {"as_of": as_of, "watchlist": {
        w["mint"]: {"price_usd": w.get("price_usd"),
                    "reserve_in_usd": w.get("reserve_in_usd")}
        for w in watchlist}}
    with open(state_path, "w", encoding="utf-8") as f:
        json.dump(new_state, f, indent=2, sort_keys=True)
    return report


def run_wallet(address, mode, out_dir, bundle_path):
    os.makedirs(out_dir, exist_ok=True)
    if mode == "sample":
        bundle = load_sample(bundle_path)
        as_of = bundle["as_of"]
        wallet = bundle.get("wallet") or {}
        rows = []
        total = 0.0
        for h in wallet.get("holdings", []):
            try:
                amount = float(h.get("amount") or 0)
            except (TypeError, ValueError):
                amount = 0.0
            price = h.get("price_usd")
            value = amount * float(price) if price is not None else None
            if value is not None:
                total += value
            rows.append({"mint": h["mint"], "symbol": h.get("symbol"),
                         "name": h.get("name"), "amount": h.get("amount"),
                         "decimals": h.get("decimals"),
                         "price_usd": price, "value_usd": value})
        rows.sort(key=lambda r: (r["value_usd"] is None, -(r["value_usd"] or 0)))
        top = (rows[0]["value_usd"] / total * 100
               if total > 0 and rows and rows[0]["value_usd"] is not None else None)
        memo = {"address": wallet.get("address", address), "holdings": rows,
                "total_value_usd": round(total, 2), "holding_count": len(rows),
                "top_holding_share_pct": round(top, 1) if top is not None else None}
    else:
        cg = CoinGecko(api_key=os.environ.get("COINGECKO_API_KEY"),
                       plan=os.environ.get("COINGECKO_API_PLAN", "demo"))
        holdings = rpc_token_accounts(address)
        mints = sorted({h["mint"] for h in holdings if h.get("mint")})
        prices = cg.token_prices(mints) if mints else {}
        if not prices and mints:
            data, _ = http_get_json(
                GT_BASE + "/simple/networks/solana/token_price/" + ",".join(mints[:30]))
            if data:
                prices = (_data_attrs(data)).get("token_prices", {})
        memo = wallet_memo(address, prices)
        # enrich with names via single-token lookups (best effort)
        for h in memo["holdings"]:
            data, _ = http_get_json(
                GT_BASE + "/networks/solana/tokens/" + h["mint"])
            a = _data_attrs(data)
            if a:
                h["symbol"] = a.get("symbol")
                h["name"] = a.get("name")
        as_of = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(os.path.join(out_dir, "wallet.json"), "w", encoding="utf-8") as f:
        json.dump(memo, f, indent=2, sort_keys=True)
    with open(os.path.join(out_dir, "wallet.html"), "w", encoding="utf-8") as f:
        f.write(render_wallet_page(memo, as_of, mode))
    return memo


# ---------------------------------------------------------------- CLI
def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="sentinel.py",
        description="Long-Tail Sentinel — Solana new-pool risk scout + watchlist monitor.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="scan new pools + watchlist (default command)")
    p_scan.add_argument("--mode", choices=["sample", "live"], default="sample")
    p_scan.add_argument("--out", default="output")
    p_scan.add_argument("--config", default="config.json")
    p_scan.add_argument("--max-pools", type=int, default=6)
    p_scan.add_argument("--bundle", default="sample_data/sample_bundle.json")

    p_wallet = sub.add_parser("wallet", help="read-only wallet memo")
    p_wallet.add_argument("address")
    p_wallet.add_argument("--mode", choices=["sample", "live"], default="sample")
    p_wallet.add_argument("--out", default="output")
    p_wallet.add_argument("--bundle", default="sample_data/sample_bundle.json")

    args = parser.parse_args(argv)
    if args.cmd == "scan":
        config = load_config(args.config)
        report = run_scan(args.mode, args.out, config, args.bundle,
                          max_pools=args.max_pools)
        print("mode=%s feed=%s pools=%d alerts=%d"
              % (report["mode"], report["feed"], len(report["pools"]),
                 len(report["alerts"])))
        for p in report["pools"]:
            print("  %3d %-9s %-28s %s" % (
                p["risk"]["score"], p["risk"]["band"],
                (p["token"].get("symbol") or "?")[:28],
                p["pool"].get("pool_name") or ""))
        for a in report["alerts"]:
            print("  ALERT [%s] %s" % (a["severity"], a["message"]))
        print("wrote %s/report.json %s/dashboard.html"
              % (args.out, args.out))
    else:
        memo = run_wallet(args.address, args.mode, args.out, args.bundle)
        print("wallet=%s holdings=%d total_value_usd=%s"
              % (memo["address"], memo["holding_count"], memo["total_value_usd"]))
        for h in memo["holdings"]:
            print("  %-10s %-14s %s" % (h.get("symbol") or h["mint"][:10],
                                        h.get("amount") or "0",
                                        fmt_usd(h.get("value_usd"))))
        print("wrote %s/wallet.json %s/wallet.html" % (args.out, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
