# Agent TimeMap — Cryptographic Identity + Latency-Aware Security for Multi-Agent Systems

A production-grade Python framework for building **tamper-evident, identity-verified, latency-monitored** agent-to-agent communication pipelines. Standard library only — no external dependencies.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        AGENT IDENTITY REGISTRY                      │
│   Issues HMAC-SHA256 badges: role-bound, master-secret-derived      │
│   Web: signed base64 cookie tokens  │  App: device-bound hash tokens │
└────────────────────────┬────────────────────────────────────────────┘
                         │  badges issued at boot
         ┌───────────────┼───────────────┐
         ▼               ▼               ▼
  ┌─────────────┐  ┌───────────┐  ┌──────────────┐
  │  CONSUMER   │  │ MIDDLEMAN │  │   MERCHANT   │
  │ (Tenant /   │  │ (Central  │  │ (Landlord /  │
  │  Buyer)     │  │  Broker)  │  │  Business)   │
  └──────┬──────┘  └─────┬─────┘  └──────┬───────┘
         │               │               │
         │  ①  signed    │               │
         │  Envelope ───►│               │
         │               │  ② verify +   │
         │               │  add MM stamp │
         │               │  ────────────►│
         │               │               │  ③ verify both
         │               │               │  sigs, process
         │               │  ④ response ◄─│
         │               │  verify Merch │
         │               │  add RELAYED  │
         │◄──────────────│  stamp        │
         │  ⑤ verify MM  │               │
         │  correlate RTT│               │
         ▼               ▼               ▼

Each arrow carries a signed Envelope with:
  • sender_sig   — HMAC-SHA256 by sender, over (payload_hash, nonce, service_domain, role)
  • mm_sig       — HMAC-SHA256 by Middleman, over stable structural fields only
  • TimeMap      — ordered chain of signed (event, agent, ts) entries
  • nonce        — one-time UUID4, spent ledger prevents replay
```

---

## Security Properties

### Identity Badges
- Every agent gets a **role-bound badge key** derived from `HMAC(master_secret, agent_id:role)`.
- Badges are **not transferable** — a Consumer cannot forge a Middleman badge.
- Badge keys are **never transmitted** — only signatures travel on the wire.

### Signed Envelopes
- **Canonical JSON signing**: `json.dumps(sort_keys=True)` for deterministic HMAC input.
- **Service domain binding**: every signed core includes `service_domain` (`REAL_ESTATE`, `FOOD`, …), making cross-domain replay impossible.
- **Constant-time comparison**: all signature checks use `hmac.compare_digest()` to prevent timing attacks.
- **mm_core reconstructed locally**: the receiver always reconstructs the mm_core dict from envelope fields — it is never trusted from the wire, preventing canonicalization attacks.

### TimeMap Chain
- Every hop (SENT → FORWARDED → RELAYED) appends a **signed timestamp entry** `{event, agent_id, ts, entry_sig}`.
- Signatures on TimeMap entries are verified end-to-end.
- The chain travels with the message; any tampering breaks an entry signature.

### Replay Prevention
- One-time nonces (UUID4) are stored in a **spent ledger**.
- Nonces are recorded **only after all signature checks pass** — a malformed message cannot burn a legitimate nonce.
- Messages older than 30 seconds are rejected (configurable `REPLAY_WINDOW_S`).

### Latency & Jitter Detection
- **Rolling per-route baseline**: each (src → dst) route maintains a sliding window of recent latencies.
- **Threshold alerts**: WARN at 300 ms, ALERT at 1 500 ms (configurable).
- **Jitter spike detection**: flag when observed latency exceeds `JITTER_RATIO × baseline` (default 3×).
- **Clock skew guard**: detects out-of-order timestamps across agents (threshold 500 ms).

### Circuit Breaker (ThreatEngine)
- Per-channel (Consumer × Merchant pair) **threat scorer**.
- Points: OK=0, WARN=1, ALERT=3, BLOCKED=10.
- **STALE** at 4 pts — channel flagged but traffic continues with monitoring.
- **SHUTDOWN** at 8 pts — channel locked, authority alert emitted.
- Middleman can stale or shut down any channel independently.

### Authentication
- **Web (cookie)**: `base64(agent_id:role:session_id:ts).HMAC` — max-age expiry enforced.
- **App (hash token)**: `SHA-256(agent_id:role:device_fingerprint:token_id:salt)` with HMAC signature — device-bound.

---

## Directory Layout

```
agent-timemap/
├── core/
│   ├── registry.py     # Badge issuance, sign/verify, cookie & app tokens
│   ├── timemap.py      # TimeMap chain, LatencyAnalyser, clock-skew & age checks
│   └── threat.py       # ThreatEngine circuit breaker, ThreatEvent scoring
├── transport/
│   └── envelope.py     # Signed message container (Envelope class)
├── agents/
│   ├── consumer.py     # ConsumerAgent — builds requests, verifies responses
│   ├── middleman.py    # MiddlemanAgent — verifies, stamps, relays, monitors
│   └── merchant.py     # MerchantAgent — dual-sig verification, business logic
└── main.py             # 7-scenario demo (run with: python main.py)
```

---

## Running the Demo

```bash
# No pip install needed — standard library only
python main.py
```

**Demo scenarios:**

| # | Test | Expected |
|---|------|----------|
| 1 | Valid full round-trip (Consumer → MM → Merchant → MM → Consumer) | ✓ ACCEPTED |
| 2 | Replay attack — same envelope sent twice | ✗ BLOCKED (spent nonce) |
| 3 | Direct bypass — Consumer skips Middleman | ✗ BLOCKED (no MM stamp) |
| 4 | Role spoofing — Consumer forges MM stamp | ✗ BLOCKED (bad MM sig) |
| 5 | High-latency / jitter injection | ⚠ WARNED (latency flags) |
| 6 | Repeated ALERTs trip circuit breaker | ✗ SHUTDOWN (authority alert) |
| 7 | Multi-merchant fan-out from one Consumer | ✓ ACCEPTED (both merchants) |

---

## Real Estate Usage Example

```python
from core import registry
from agents.consumer import ConsumerAgent
from agents.middleman import MiddlemanAgent
from agents.merchant import MerchantAgent

# Boot — registry issues badges
consumer_badge = registry.issue_badge("tenant-alice", "ROLE:CONSUMER")
mm_badge       = registry.issue_badge("platform-mm", "ROLE:MIDDLEMAN")
merchant_badge = registry.issue_badge("landlord-b", "ROLE:MERCHANT")

# Web auth for consumer
cookie = registry.issue_cookie_token("tenant-alice", "ROLE:CONSUMER", "sess-xyz")
# App auth for merchant
app_token = registry.issue_app_token("landlord-b", "ROLE:MERCHANT", "device-fp-123")

# Instantiate agents
consumer = ConsumerAgent(consumer_badge)
mm       = MiddlemanAgent(mm_badge,
               consumer_badges={"tenant-alice": consumer_badge},
               merchant_badges={"landlord-b": merchant_badge})
merchant = MerchantAgent(merchant_badge, mm_badge,
               consumer_badges={"tenant-alice": consumer_badge})

# Consumer requests a viewing
env = consumer.build_request(
    merchant_id    = "landlord-b",
    action         = "BOOK_VIEWING",
    payload_data   = {"unit": "Apt #42", "date": "2026-12-10"},
    service_domain = "REAL_ESTATE",
)

# Middleman verifies & forwards; Merchant verifies & processes
forwarded  = mm.forward_request(env)
result     = merchant.handle_request(forwarded)
response   = merchant.build_response(forwarded, result["response"])
relayed    = mm.forward_response(response, consumer_badge["agent_id"])
final      = consumer.receive_response(relayed, mm_badge)

print(final["payload"])   # → {"status": "CONFIRMED", "message": "..."}
```

---

## Configuration Constants

| File | Constant | Default | Meaning |
|------|----------|---------|---------|
| `core/timemap.py` | `LATENCY_WARN_MS` | 300 | Hop latency WARN threshold |
| `core/timemap.py` | `LATENCY_ALERT_MS` | 1 500 | Hop latency ALERT threshold |
| `core/timemap.py` | `REPLAY_WINDOW_S` | 30 | Message age limit (seconds) |
| `core/timemap.py` | `CLOCK_SKEW_MS` | 500 | Max tolerated clock difference |
| `core/timemap.py` | `JITTER_RATIO` | 3.0 | Jitter spike multiplier |
| `core/threat.py` | `STALE_THRESHOLD` | 4 | Score to STALE a channel |
| `core/threat.py` | `SHUTDOWN_THRESHOLD` | 8 | Score to SHUTDOWN a channel |
| `core/registry.py` | `_MASTER_SECRET` | *(change in prod)* | HMAC master key |

> **Production note:** Replace `_MASTER_SECRET` in `core/registry.py` with a secret loaded from a secure vault (e.g., AWS Secrets Manager, HashiCorp Vault). Never commit the real secret.

---

## License

MIT — see [LICENSE](LICENSE).
